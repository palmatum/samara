// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! The Windows spooler's jobs, from its API (see
//! [`super::print::ask_spooler`]): the local printers (`EnumPrintersW`),
//! then each one's jobs (`EnumJobsW`), or one job by id (`GetJobW`), at
//! `JOB_INFO_2`. Everything is bounded: at most [`MAX_PRINTERS`] printers
//! and [`MAX_JOBS`] jobs each, in buffers of at most [`MAX_BUFFER`] bytes;
//! what is left out makes the listing incomplete. Strings are read only
//! inside the buffer the spooler filled, up to their end or a limit.

#![allow(unsafe_code)]

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};
use windows_sys::Win32::Graphics::Printing::{
    ClosePrinter, EnumJobsW, EnumPrintersW, GetJobW, JOB_INFO_2W, JOB_STATUS_SPOOLING,
    OpenPrinterW, PRINTER_ENUM_LOCAL, PRINTER_HANDLE, PRINTER_INFO_4W,
};
use windows_sys::core::BOOL;

use super::print::{Listing, MAX_FIELD, SpoolerJob, utc_ms};

/// Printers looked at, at most.
pub const MAX_PRINTERS: usize = 64;
/// Jobs looked at per printer, at most.
pub const MAX_JOBS: u32 = 64;
/// Bytes of one answer from the spooler, at most.
pub const MAX_BUFFER: u32 = 1 << 20;
/// UTF-16 units of a printer's name, at most (the spooler allows 220).
const MAX_NAME: usize = 1024;

/// The spooler's jobs on the local printers, or only job `id`.
pub fn list(id: Option<u32>) -> Option<Listing> {
    let local = std::env::var("COMPUTERNAME").unwrap_or_default();
    // SAFETY: the buffer and counts are the ones `fill` passes, valid for
    // the call; no name is given (local printers).
    let (buf, n) = fill(|b, len, needed, count| unsafe {
        EnumPrintersW(
            PRINTER_ENUM_LOCAL,
            std::ptr::null(),
            4,
            b,
            len,
            needed,
            count,
        )
    })?;
    let printers = entries::<PRINTER_INFO_4W>(&buf, n)?;
    let mut listing = Listing {
        jobs: vec![],
        complete: printers.len() <= MAX_PRINTERS,
    };
    for p in printers.iter().take(MAX_PRINTERS) {
        let Some(name) = units(p.pPrinterName, &buf, MAX_NAME) else {
            listing.complete = false;
            continue;
        };
        let name: Vec<u16> = name.iter().copied().chain([0]).collect();
        let mut h = PRINTER_HANDLE::default();
        // SAFETY: `name` is NUL-terminated and lives for the call; `h` is a
        // live handle value for it to fill in. No defaults: use access.
        if unsafe { OpenPrinterW(name.as_ptr(), &mut h, std::ptr::null()) } == 0 {
            listing.complete = false;
            continue;
        }
        let _close = Close(h);
        let jobs = match id {
            // No such job on this printer is an error: just not here.
            // SAFETY: as above, with the handle open until `_close`.
            Some(id) => fill(|b, len, needed, count| {
                *count = 1;
                unsafe { GetJobW(h, id, 2, b, len, needed) }
            }),
            // One more than kept, to know if any were left out.
            // SAFETY: as above.
            None => fill(|b, len, needed, count| unsafe {
                EnumJobsW(h, 0, MAX_JOBS + 1, 2, b, len, needed, count)
            }),
        };
        let Some((jbuf, n)) = jobs else {
            if id.is_none() {
                listing.complete = false;
            }
            continue;
        };
        if n > MAX_JOBS {
            listing.complete = false;
        }
        let Some(infos) = entries::<JOB_INFO_2W>(&jbuf, n.min(MAX_JOBS)) else {
            listing.complete = false;
            continue;
        };
        for j in infos {
            listing.jobs.push(job(j, &jbuf, &local));
        }
    }
    Some(listing)
}

fn job(j: &JOB_INFO_2W, buf: &[u64], local: &str) -> SpoolerJob {
    let text = |p: *mut u16| {
        units(p, buf, MAX_FIELD * 2)
            .map(String::from_utf16_lossy)
            .unwrap_or_default()
    };
    let mut out = SpoolerJob::new(
        j.JobId,
        &text(j.pDocument),
        &text(j.pUserName),
        &text(j.pPrinterName),
        &text(j.pMachineName),
        local,
    );
    let t = j.Submitted;
    out.submitted_ms = utc_ms(
        (t.wYear, t.wMonth, t.wDay),
        (t.wHour, t.wMinute, t.wSecond, t.wMilliseconds),
    );
    out.size = u64::from(j.Size);
    out.spooling = j.Status & JOB_STATUS_SPOOLING != 0;
    out
}

/// Closes a printer handle when dropped.
struct Close(PRINTER_HANDLE);

impl Drop for Close {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by OpenPrinterW and is closed once.
        unsafe { ClosePrinter(self.0) };
    }
}

/// Call a spooler function that fills a buffer, with one as large as it
/// asks for (at most [`MAX_BUFFER`], three tries as what it lists grows):
/// the buffer, 8-byte aligned for the structures in it, and the count.
fn fill(mut call: impl FnMut(*mut u8, u32, &mut u32, &mut u32) -> BOOL) -> Option<(Vec<u64>, u32)> {
    let mut buf: Vec<u64> = vec![];
    for _ in 0..3 {
        let len = u32::try_from(buf.len() * 8).ok()?;
        let (mut needed, mut count) = (0, 0);
        let ptr = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr().cast::<u8>()
        };
        if call(ptr, len, &mut needed, &mut count) != 0 {
            return Some((buf, count));
        }
        // SAFETY: reads the calling thread's last error.
        let e = unsafe { GetLastError() };
        if e != ERROR_INSUFFICIENT_BUFFER || needed == 0 || needed > MAX_BUFFER {
            return None;
        }
        buf = vec![0; (needed as usize).div_ceil(8)];
    }
    None
}

/// The first `n` structures in `buf`, if it holds that many.
fn entries<T>(buf: &[u64], n: u32) -> Option<&[T]> {
    let n = usize::try_from(n).ok()?;
    if n == 0 {
        return Some(&[]);
    }
    if n.checked_mul(size_of::<T>())? > buf.len() * 8 || align_of::<T>() > 8 {
        return None;
    }
    // SAFETY: `n` values of `T` fit in `buf`, which is 8-byte aligned (as
    // much as `T` needs) and lives as long as the slice; the spooler wrote
    // them there, and `T` is plain data (integers and pointers).
    Some(unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<T>(), n) })
}

/// The UTF-16 string at `p`, if it is inside `buf`: up to its end, the
/// buffer's end, or `max` units.
fn units(p: *const u16, buf: &[u64], max: usize) -> Option<&[u16]> {
    let base = buf.as_ptr() as usize;
    let end = base + buf.len() * 8;
    let start = p as usize;
    if p.is_null() || start < base || start >= end || !(start - base).is_multiple_of(2) {
        return None;
    }
    let len = ((end - start) / 2).min(max);
    // SAFETY: `start .. start + 2 * len` is inside `buf`, 2-byte aligned,
    // and `buf` lives as long as the slice.
    let all = unsafe { std::slice::from_raw_parts(p, len) };
    let n = all.iter().position(|&u| u == 0).unwrap_or(len);
    Some(&all[..n])
}
