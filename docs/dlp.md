# DLP content inspection

`samara-dlp` is the engine that looks inside files. It has no I/O: the
agent hands it a file's bytes and gets back one finding per classifier
that matched. This page covers what it finds, what it reports, the
policy that says what to look for, and how findings are kept on the
server, and how the agent watches the channels data leaves by: removable
drives, cloud-sync folders, the browser, printing and sent mail.

Try it on a file with the agent's developer command:

```
samara-agent scan report.docx
```

## What leaves the device

For each classifier that matched, a finding has:

- the classifier id and its category: `phi_pii`, `financial`, `secrets`
  or `custom`;
- how many matches there were;
- up to 3 samples. A sample is a match with up to 40 bytes of context on
  its own line, at most 160 characters.

In a sample, **every** value any classifier found is masked, not just the
one the sample is for. A value that crosses the edge of the context is
masked whole, never shown in part.

- Identifiers keep their last 4 letters and digits when they have more
  than 8, so `123-45-6789` becomes `***-**-6789`. Shorter values are
  fully masked: `01/02/1980` becomes `**/**/****`. ASCII punctuation and
  spaces are kept; every other character, in any script, is masked.
- Secrets show only their length, such as `[secret, 23 chars]`. Any part
  of a key or password helps guess it. A private key is masked from its
  header to its `-----END` line, and a password to the end of its line.
- A value matched by two classifiers is masked as a secret if either one
  is. A password that looks like an email address shows no tail.
- Every built-in runs, even those a policy doesn't report, so their values
  are masked in the samples of those it does.
- A classifier counts at most 100,000 matches (the finding says it was
  `capped`). Past 100,000 values in one file, no samples are kept at all.

The words around a match are shown as they are, so a sample can show the
label of a value ("Patient SSN ***-**-6789"). That is the point: it says
what was found without showing it. The flip side: a sensitive value that
no classifier recognises, sitting within 40 bytes of one that is, is shown
as it is.

## Built-in classifiers

Several formats are too common to match on their own. Those classifiers
need a keyword just before the value (up to 4 separators such as `:`,
`#` or spaces), or a checksum.

| Id | Finds | Check |
|----|-------|-------|
| **PHI / PII** | | |
| `us_ssn` | Social Security number, `123-45-6789` or spaced | no 000, 666 or 9xx area; no 00 group or 0000 serial |
| `us_ssn_bare` | 9 digits after "SSN" or "social security" | as above |
| `us_itin` | Individual Taxpayer Identification number | 9xx and the ITIN group ranges |
| `medicare_mbi` | Medicare Beneficiary Identifier | format (letters S, L, O, I, B, Z excluded) |
| `npi` | National Provider Identifier after "NPI" | Luhn with the 80840 prefix |
| `medical_record_number` | After "MRN", "medical record" or "patient id" | has a digit |
| `date_of_birth` | A date after "DOB", "date of birth" or "birthdate" | |
| `icd10_code` | ICD-10 code after "ICD", "diagnosis" or "dx" | |
| `us_passport` | Passport number after "passport" | |
| `email_address` | Email address | |
| **Financial** | | |
| `credit_card` | Card number (13-19 digits, Amex 4-6-5 too) | Luhn; one kind of separator; not all one digit |
| `iban` | International bank account number | ISO 13616 mod 97 |
| `aba_routing` | US routing number after "routing", "ABA" or "RTN" | ABA checksum |
| `bank_account` | 6-17 digits after "account" or "acct" | |
| **Secrets** | | |
| `aws_access_key` | AWS access key ID | |
| `aws_secret_key` | 40-character key near "aws" and "secret" | |
| `private_key` | PEM or PGP private key | |
| `github_token` | GitHub tokens (`ghp_` and others, fine-grained) | |
| `gitlab_token` | GitLab personal access token | |
| `slack_token` | Slack bot, user and app tokens | |
| `slack_webhook` | Slack incoming webhook URL | |
| `google_api_key` | Google API key | |
| `stripe_key` | Stripe live secret or restricted key | |
| `jwt` | JSON Web Token | |
| `azure_storage_key` | Azure storage `AccountKey=` | |
| `password_assignment` | `password = ...`, `passphrase: ...` and the like | at least 4 characters |
| `credential_url` | Password in a database or service URL | |

Categories map to frameworks: PHI/PII to HIPAA, financial to SOC 2, and
secrets to both.

## Your own classifiers

An organization can add up to 20 classifiers of its own, each a regular
expression. Matching uses the `regex` crate, which runs in time linear in
the text, and has no backreferences or lookaround. A pattern:

- has an id of 1-64 `a-z`, `0-9` and `_` that isn't a built-in's;
- is 1-512 bytes long;
- must compile within 1 MiB. Long repeats of Unicode classes are large:
  `\w{20}` fits but `\w{64}` doesn't. Use `[A-Za-z0-9_]{64}` instead;
- must not match empty text.

A group named `v` marks the value to mask, so the rest of the match stays
readable. For example, `EMP-(?P<v>\d{6})` shows `EMP-******`. Without one,
the whole match is masked.

## Policy

An organization's DLP policy is part of its agent policy
(`GET`/`PUT /api/v1/orgs/{org}/policy`, or **Policies → Data loss
rules** in the console). A rule says:

- which classifiers to look for: built-in ids, or the organization's own;
- how many matches it takes (`min_matches`, 1 by default);
- which channels it covers: `usb`, `cloud_sync`, `browser_upload`,
  `browser_paste`, `email` and `print`. None means all;
- what happens when it matches: `audit` records a finding; `alert` also
  raises an alert at the rule's severity. Agents can't warn or block yet,
  so the server refuses `block` rather than promise it.

```json
{
  "dlp_classifiers": [
    {"id": "employee_id", "name": "Employee ID", "pattern": "EMP-(?P<v>\\d{6})"}
  ],
  "dlp_rules": [
    {"id": "phi_usb", "name": "PHI to USB", "detectors": ["us_ssn", "employee_id"],
     "action": "alert", "severity": "high", "channels": ["usb"]}
  ]
}
```

The server checks a policy before saving it: classifier patterns as
described above, ids of 1-64 `a-z`, `0-9` and `_`, unique, names of 1-100
characters with no control characters, at most 64 rules each naming at least
one known classifier, each once, and known channels. Unknown fields
are refused, so a misspelt one isn't silently dropped. `GET /api/v1/dlp/classifiers`
lists the built-ins and channels a rule can use.

The SOC 2 and HIPAA baselines come with data loss rules that can be added
from the Policies tab like their other items (see
[baselines.md](baselines.md)).

## Findings on the server

Each finding is kept with the device, the time, the rule, the channel,
the **full path** of the file, the process and user, whether the file was
only partly scanned, and per classifier its category, count and masked
samples. Organizations host the server themselves, and an investigator
needs to know which file held what. The masked samples are the only
content kept.

- `GET /api/v1/orgs/{org}/dlp/findings` lists them newest first, for any
  role. Use `?agent=` for one device, `?limit=` (up to 500) and
  `?before=<seq>` to page back. The console's **Data loss** tab shows them.
- The server keeps the newest 5,000 per device and 50,000 per
  organization, and at most 1,000 from one report stream.
- Alerts, notifications and the event log never carry samples. An
  alert names the rule, the classifiers, the counts and the file.
- What an agent reports is cleaned and bounded: paths up to 2,048
  characters, 16 classifiers per finding, 3 samples of up to 200
  characters each, no control or invisible characters. Categories come
  from the server's own list, not the agent. Unknown channels are stored
  as `other` and invalid rule ids as `unknown`.
- A finding for a rule the policy doesn't have (an agent with an older
  policy) still raises an alert, at high, so it isn't lost.

## Documents

Before scanning, `extract::text` turns a file into text:

- **Word, Excel and PowerPoint** (`.docx`, `.xlsx`, `.pptx`): the text of
  the body, headers and footers, notes, comments, shared strings, sheets
  and slides. Table cells and spreadsheet cells are kept apart by tabs, and
  paragraphs and rows by newlines, so a label and its value stay on one
  line. Files embedded in them are read too.
- **Zip archives**: each entry, and zips inside zips, 2 levels deep. A
  zip with something in front of it (a self-extracting archive) is found
  by its end record. Every Office part is read, document properties
  included; XML attributes and comments are read too.
- **PDFs**: each page's text in page order, from the text the page draws
  (through the font's ToUnicode map where it has one, so text in
  composite fonts, as Chrome and Word write them, is read). Words and lines
  are told apart by where the text is placed, so a value drawn a glyph at a
  time stays whole. Then form field values, annotations, bookmarks and
  document information, XMP metadata, embedded files (read like any
  file, as one archive level), and any bytes outside the file's objects.
  Objects packed in object streams are read; a damaged or cut-off file
  gives up what it has. Cross-reference tables are left out (their offsets
  can look like card numbers). Streams compressed with `FlateDecode`,
  `LZWDecode`, `ASCII85Decode` or `ASCIIHexDecode` are read, in chains
  of up to 8, with PNG and TIFF predictors. An encrypted PDF that opens
  without a password (an empty user password, as files restricted only
  from printing or copying are) is decrypted: RC4 of 40 to 128 bits,
  AES-128 and AES-256 (revisions 2 to 6 of the standard security handler).
  The key is checked against the file before it is used, and no other
  password is ever tried: a file that needs one is counted as skipped.
- **Windows metafiles and print spool files** (EMF, and the EMF spool
  files the Windows spooler keeps of a job): the text each page draws as
  characters (EMF+ text included), a page at a time, with words and lines
  told apart by where each run is drawn. Text drawn as glyph indices (as
  browsers and DirectWrite programs print) is read through the font it is
  drawn in when the job carries that font: the spooler embeds the fonts
  the printer may not have (downloaded and private fonts, as subsets),
  and their character maps say which character each glyph is. A page
  with glyphs that can't be read that way counts as a skipped part (see
  [Blind spots](#blind-spots)). Then the runs of text in everything else
  (other records, and what lies between pages), so text can't hide in a
  file made to look like one. XPS jobs are zips, read as above, pages
  included.
- **Email messages** (`.eml`, Apple Mail's `.emlx`, mailboxes): the
  message as it is, then each base64 or quoted-printable part decoded and
  read like a file of its own, so an attachment's text is read (a PDF or
  Word attachment for its text, a zip for its entries), encoded words in
  headers (`=?utf-8?B?...?=`) decoded in place, and attachments' names
  however they are written (`filename*=utf-8''...`). The message's
  structure is read as mail clients read it, so a part can't be hidden
  in one of them by misleading the scan.
  Decoding only adds text: any file with an encoded part has it decoded
  whatever else it is, so nothing hides by looking like a message, or by
  not looking like one.
- **UTF-16 text** with a byte-order mark, converted.
- Anything else is scanned as it is.

Files are untrusted, so extraction is bounded:

- total text at most 32 MiB;
- each entry read at most 16 MiB, and all entries together, at every
  depth, inflate at most 128 MiB, so a zip bomb inflates no further;
- an archive listing more than 10,000 entries isn't opened;
- entries whose data overlaps an entry already read are skipped, so
  thousands of entries pointing at one block cost one read;
- only stored and deflated entries are read. Encrypted entries, and other
  compression methods, are skipped and counted;
- XML that can't be parsed is scanned as it is from where parsing failed;
- XML is read as a stream. No DTD is loaded, and only the five predefined
  entities and character references are expanded;
- PDF streams decode within the same limits as archive entries, every
  stage of a chain counted (so an LZW code bomb, a run of ASCII85 `z`s or
  Flate inside Flate decodes no further than a zip bomb), and every read
  counts what it reads against them as well as what it decodes: a
  stream listed many times costs as much as many streams. A stream whose
  filter isn't read isn't decrypted either.
  A page's content is at most `max_part` bytes. At most 200,000 objects and
  1,000,000 values in them are kept, nested at most 32 deep; a font's
  ToUnicode map holds at most 65,536 codes; page trees, form XObjects and
  parents are followed with a visited set or a depth limit, so a loop
  ends; the work of finding objects is linear in the file's size, however
  it is laid out; and what is done again for each use of a shared object
  (reading a stream, looking through a dictionary, a CMap range or a run
  of glyph widths) is at most about four million steps per file, while
  page resources are looked through once and kept.
- fonts embedded in an EMF spool file are read only for their character
  maps (and names, to tell which font a page draws in): at most 64 fonts,
  mapping at most 262,144 glyphs between them, and about four million
  steps for all of a file's fonts; a font past a limit isn't read (the
  file is marked cut short), and a font that lies about its tables gives
  up what it has.
- message parts decode within the same limits as archive entries, and a
  message in a message counts as an archive level. A message is read in
  one pass, following its structure as mail clients do (attached messages
  included). Where clients would read it differently, both ways are
  decoded. Multiparts nest at most 32 deep (deeper, the file is marked
  cut short).

When a limit cuts something off, the result says so (`truncated`), as it
does for an archive nested too deep to open, and for entries it couldn't
read (`skipped`).

## On the device: removable drives and cloud-sync folders

The agent watches a channel's folders only while a rule in the
organization's policy covers that channel. Without one, it watches
nothing.

**Removable drives** (channel `usb`). A drive is removable if:

- **Windows:** Windows calls it removable, or its disk is on a USB, SD,
  MMC or FireWire bus. USB disks often present as fixed, so the bus is
  checked too. The system drive never is.
- **macOS:** `diskutil` reports it as external or removable media. Disk
  images and the boot volume never are.

**Cloud-sync folders** (channel `cloud_sync`): what is saved there, the
sync client uploads. In every person's home directory (not `Shared`,
`Public`, `Default` or `Guest`):

- **macOS:** each provider's folder in `~/Library/CloudStorage` (current
  OneDrive, Dropbox, Google Drive and Box clients), iCloud Drive
  (`~/Library/Mobile Documents/com~apple~CloudDocs`), and an older
  `~/Dropbox`.
- **Windows:** folders named `OneDrive*` (personal and "OneDrive -
  Organization"), `Dropbox*`, `iCloudDrive` and `Box`.
- A home or folder that is a link is skipped: where it points is the
  user's choice.

Each file written to a watched folder is scanned once it has been
unwritten for 2 seconds, and again only if its size or modification time
changes. The rules that match are reported as findings with the file's
path and size. Agents can't warn or block yet, so a finding is recorded as
audited, and the server decides from the policy whether it alerts.

What the agent reads, and how much:

- Only regular files in the folder, reached without following a link
  anywhere on the way. The path is walked one name at a time from a
  directory no user can replace: the drive's root, or for a sync folder
  the directory holding the homes (`/Users`, `C:\Users`). A name that is
  a link (a symbolic link, or on Windows a junction, mount point or other
  name-surrogate reparse point) is refused, even one pointing elsewhere in
  the folder. So a directory swapped for a link between the write and the
  scan can't lead the read elsewhere, and on Windows a link to a network
  share can't make the device sign in to it. Pipes and devices aren't
  opened. On macOS and Linux, a hard link to a file owned by someone other
  than the folder's owner is refused too, since macOS lets anyone link a
  file they can't read into their own folder. Other reparse points, such as OneDrive's own files, are read.
- Only content that is on the device. A cloud-only placeholder is skipped,
  never downloaded: on macOS a dataless file, which the agent's reads are
  set to fail on rather than download; on Windows a file marked offline or
  recalled on open or on access.
- At most 64 MiB of a file; beyond that the finding says `truncated`.
- Bookkeeping is skipped: the drives' own (`.Spotlight-V100`,
  `.fseventsd`, `.Trashes`, `System Volume Information`, `$RECYCLE.BIN`),
  the sync clients' (`.dropbox`, `.dropbox.cache`, Google Drive's
  `.tmp.drivedownload` and `.tmp.driveupload`, `desktop.ini`), Office lock
  files (`~$...`), AppleDouble files (`._...`) and `.DS_Store`.
- At most 10,000 files wait to be scanned at once. Files past that, and
  any the system says it lost track of, aren't scanned. The agent reports
  how many as a **gap**: a report with no matches and `unscanned` set,
  one per channel, naming the folders. The server raises a medium alert,
  "Files not scanned for sensitive data via usb" (or `cloud_sync`;
  `dlp:unscanned`), whatever the policy's action, and doesn't store it as
  a finding. Flooding a folder to hide a copy therefore shows up.
- A file that takes more than 2 seconds to open, or 2 minutes to read
  and scan, is given up on and counted in the gap report too, and the
  agent goes on to the next file. On Windows a user can hold up the open
  of a file they wrote for as long as they like (an oplock), so this
  keeps one file from holding up all the others. Such an open can't be
  stopped: while 8 are still waiting, files aren't opened at all, only
  counted in the gap report, until they let go. A file given up on is
  scanned when it is next written. A user who lets each open go just
  short of the limit still delays scanning by up to 2 seconds a file, and
  a file removed before its turn (a drive pulled out) isn't scanned.
- File and folder names are sent as they are, in the finding's path. A
  sensitive value in a file name isn't masked.
- **macOS privacy (TCC):** cloud folders are protected. The agent needs
  Full Disk Access, granted by an MDM privacy profile, to read them;
  without it those files are unreadable and nothing is reported.

## In the browser: uploads and pastes

Channels `browser_upload` and `browser_paste`: what the browser extension
sees chosen for upload or pasted into a page in Chrome or Edge. The
extension's content script, in every page and frame, hands it to the agent, which scans it like a file: uploads as
documents (above), pastes as text, at most 16 MiB of either (beyond that
the finding says `truncated`). The finding names the signed-in user and
the page's origin, never its full address; an upload's names the file.
How it gets there, and what the extension sends: [browser.md](browser.md#dlp-uploads-and-pastes).

## Printing

Channel `print`: what is printed. On **macOS**, every job goes through
CUPS, which spools each document to `/var/spool/cups` as it was
submitted: a PDF from an app's print dialog, or the file itself from
`lp`. The agent watches the spool while a rule covers `print`, and scans
each spooled document (`d<job>-<doc>`) as a file, with the same limits as
above. PDFs are read as text (see [Documents](#documents)).

- The finding names the job rather than its spool file: its title (or
  the printed file's name), the printer and, for a job sent from another
  machine, where it came from, as in `"Payroll Q3.pdf" printed to
  Office_Laser`. The user is the one CUPS recorded for the job. These come
  from the job's attributes (`c<job>`), at most 64 KiB of them, each value
  cut to 200 characters with control and direction-changing characters
  replaced. As with file names, a sensitive value in a job's title isn't
  masked.
- CUPS writes a job's attributes up to 30 seconds after the job starts,
  so a spooled document is scanned once it has been unwritten for 40
  seconds. A job whose attributes still aren't there is reported as
  "a job printed to a printer".
- Only the documents are scanned. The attributes, CUPS's caches and its
  filters' temporary files are not.
- CUPS keeps spooled documents for a day after printing by default
  (`PreserveJobFiles`), so the 40 seconds lose nothing.

On **Windows**, the spooler keeps each job in its folder
(`%SystemRoot%\System32\spool\PRINTERS`) as `<n>.SPL` or `FP<n>.SPL`:
what the printer driver was given. That's an EMF spool file for most
printers, an XPS zip for newer drivers (both read as text, see
[Documents](#documents)), or the printer's own language, scanned as it
is. The job's details are in the shadow file beside it (`<n>.SHD`).

- The finding names the job: its title, as the program gave it (Word's
  is `Microsoft Word - name.docx`), the printer and the user, and the
  computer it came from if it isn't this one. Each is cut to 200
  characters and made safe to show.
- The spooler deletes a job once it has printed, often within a second.
  So the agent opens a spool file as soon as it is written and scans it
  through that handle once it has been quiet for 2 seconds, which keeps
  it readable after the delete. The shadow file is held open too (from
  then, or from when it is written, even while the job is still being
  opened), and read when the job is scanned.
- For a job that prints fast, the spooler keeps the shadow file open,
  shared with no reader, until it deletes it. So while a spool file is
  held, the agent also asks the spooler for its jobs (on the local
  printers, at most 64 printers and 64 jobs each), and names the job from
  that when the shadow file can't be read. The spooler may list a job
  only a moment after creating its spool file, so a job it hasn't named
  is asked about again while held (when written again, and every half second
  until it is due), 5 times at most. `<n>.SPL` is job `n`. A file
  from the spooler's pool (`FP<n>.SPL`) doesn't say which job it is, so
  it is named only if exactly one job fits it: submitted in the 30
  seconds before it was first written, and either still being spooled
  with no more bytes than the file has when asked, or spooled with
  exactly the file's bytes. If two could be
  (two printing at once), or the spooler lists more jobs than are looked
  at, or doesn't answer within a second, the job isn't named.
- Users can create files in the spool folder. A spool file with a second
  name (a link to another file) isn't read.

## Sent mail

Channel `email`: what people send, from the copy their mail client keeps
in its sent folder. The agent watches those folders in every person's
home (as for cloud-sync folders, above) while a rule covers `email`:

- **Apple Mail (macOS):** each account's sent mailbox under
  `~/Library/Mail/V<n>` (`Sent Messages.mbox`, or nested, as Gmail's
  `[Gmail].mbox/Sent Mail.mbox`). Each message is its own `.emlx` file,
  and attachments Mail keeps apart are files under `Attachments`. Each is
  scanned once, when written: Mail rewrites a message's flags at its end
  later, which isn't a new message.
- **Thunderbird (macOS and Windows):** each account's sent folder in a
  profile (`~/Library/Thunderbird/Profiles`, `%APPDATA%\Thunderbird\Profiles`).
  That is a mailbox file messages are appended to, and only what was
  appended since the last scan is scanned. A mailbox changed in place
  (flags) or made smaller (compacted) has nothing new. When the agent
  first sees a mailbox (after it starts, or the folder appears), it scans
  only the last message, not the mailbox's history. A maildir profile
  keeps one file per message, each scanned once.
- Sent folders are found by name: `Sent`, `Sent Messages`, `Sent Items`
  or `Sent Mail`, in any case. Links are never followed.
- Messages are read as on every channel (see [Documents](#documents)):
  each base64 or quoted-printable part decoded, attachments as files.
- The finding names the mailbox or message file, and the home's owner as
  the user: the home folder's name, which on Windows can differ from the
  account's (`alice.CORP`). Its size is what was scanned: for a mailbox, what was
  appended.
- **macOS privacy (TCC):** `~/Library/Mail` is protected, like cloud
  folders. Without Full Disk Access, granted by an MDM privacy profile,
  Apple Mail's messages are unreadable and nothing is reported.

A copy in a sent folder is evidence that a message was sent, not proof:
the user can write those files, and can send without keeping a copy.

## Blind spots

- **Removable drives:**
  - Findings don't say which program or user wrote the file. That needs
    the kernel-level sensors.
  - Files already on a drive when it is plugged in aren't scanned; only
    what is written while it is mounted.
  - Files written into a mounted disk image, or to a network share,
    aren't scanned as USB.
  - A file written and removed within 2 seconds, or a drive pulled out
    within that time, may not be scanned.
  - Files that went unscanned in a gap aren't scanned later unless they
    are written again.
- **Cloud-sync folders:**
  - A file the sync client downloads (changed on another device, or
    shared with the user) is a write too, and is reported as if it were
    going up. Until findings can say which program wrote a file, expect
    findings for inbound files.
  - Files already in the folder aren't scanned; only what is written
    while the agent watches.
  - Google Drive on Windows presents My Drive as its own drive letter,
    not a folder in the home, and isn't watched. Nor are sync folders
    moved out of the home directory, or other providers' folders.
  - A user can make their sync folder a link to elsewhere; it is then
    skipped, not followed.
- **Browser:**
  - Only Chrome and Edge with the extension. Other browsers, other apps,
    and the browser's own sync aren't seen, nor is what a page sends by
    script without a file input, a drop or a paste (typed text, a form
    filled in by script).
  - A file input inside a shadow root (some web components) is seen, but
    the page's own listeners in that root run first and can swap or stop
    the choice. Nor are files opened through
    the File System Access API (`showOpenFilePicker`), or more than 20
    files from one choice, paste or drop (the rest are logged as not
    scanned, in the browser's console).
  - A paste is read as plain text; pasted images and rich text aren't
    scanned as such.
  - A user can send the agent content that never went near a browser, a
    false finding in their own name.
- **Sent mail:**
  - Outlook keeps mail in a store of its own (`.pst`, `.ost`), and
    webmail stays on the server: neither is seen. Outlook needs an add-in.
  - A sent folder with another name (renamed, or in another language,
    as `Gesendet`) isn't watched.
  - A client set not to keep sent copies, or an IMAP account whose copies
    are only on the server, leaves nothing to scan.
  - After the agent restarts, a Thunderbird mailbox's last message is
    scanned again and may be reported twice. Messages appended while the
    agent wasn't running, before the last one, aren't scanned.
  - Messages over 64 MiB are scanned in part (`truncated`).
- **Printing:**
  - If CUPS is set not to keep job files (`PreserveJobFiles No`), a job
    that finishes printing within 40 seconds is deleted before it is
    scanned.
  - What "Save as PDF" in the print dialog writes isn't a print job: it
    is a file, seen only if it is saved to a watched folder.
  - Printing that bypasses CUPS (an app talking to a printer over the
    network itself) isn't seen.
  - The job's title and user are what the printing program and CUPS
    recorded. On a queue that doesn't authenticate, a program can claim
    another user name.
  - Windows: users can create files in the spool folder, so a spool or
    shadow file there may not be the spooler's. Its finding, title and
    user are evidence, not proof.
  - Windows: a job printed with "Print directly to the printer" set, a
    printer with its own spool folder, and more than 256 jobs written at
    once aren't all seen. A job whose shadow file can't be read (often
    so on a fast printer) and that the spooler can't be matched to (two
    jobs printing at once from the spooler's pool of files, more than 64
    jobs on a printer, a spooler that doesn't answer within a second, or
    a job to another computer's shared printer) is reported as "a job
    printed to a printer". The title the spooler gives is the printing
    program's, and a user's file in the spool folder written while
    someone else's job prints can be named after that job: evidence, not
    proof. A user's file in the spool
    folder can hold up the agent's open of it (an oplock): while 8 do,
    jobs are opened only when quiet, and may be gone by then. Once due,
    such a file is given up on after 2 seconds and reported unscanned
    (see above), as on any channel.
  - Windows: text drawn as glyph indices (browsers, DirectWrite
    programs, some drivers) is read only in fonts the job embeds. Fonts
    installed on the device usually aren't embedded, so such a page
    counts as a skipped part ("part(s) unreadable" in the finding) and
    its text isn't seen. A printer's own language (PCL, PostScript) is
    scanned as raw bytes.

- Images (no OCR), legacy `.doc`/`.xls`, RTF, OpenDocument and other
  archive formats (7z, rar, tar, gzip) are scanned as raw bytes. Their
  compressed text isn't seen.
- PDFs: encrypted ones that need a password to open, or are encrypted
  other than with the standard security handler (certificates, a custom
  handler), aren't decrypted, and are counted as skipped. Streams
  compressed with `RunLengthDecode`, or with image codecs (DCT, JPX,
  JBIG2, CCITT), are skipped and counted. Text in a composite font with no
  ToUnicode map, and text drawn as images or outlines, can't be read.
  Pages come in page order, but text within a page in the order it is
  drawn, which is usually, not always, reading order.
- Email: uuencoded parts, Outlook's `winmail.dat` (TNEF) and S/MIME
  encrypted messages aren't decoded. Text in a header's encoded words is
  read as its bytes, whatever the character set (UTF-8 and ASCII read
  right).
- EMF: text drawn as glyph indices is read only through a font the file
  embeds (as the spooler embeds downloaded and private fonts), and only
  the glyphs its character map reaches: ligatures and alternate forms
  read as U+FFFD. Glyphs in a font the file doesn't carry (fonts
  installed on the device, which a spool file only names) can't be told
  apart without that font: each page with glyphs that couldn't be read
  counts as skipped, so a policy can treat it as unscannable. Which
  embedded font a page draws in is told by the id the spooler gives it,
  or by name and style; when two embedded fonts fit equally, neither is
  guessed. A font controls how its glyphs look, so a font made to draw
  one character as another can mislead the scan, as it can a reader of a
  PDF. Text drawn as outlines isn't read. Single-byte text is read as
  Latin-1, whatever the code page.
- Password-protected Office files and encrypted zip entries can't be read.
  They are counted as skipped, so a policy can treat them as unscannable.
- A value split by formatting inside a Word run is joined. A value split
  across table cells or lines isn't.
- A sensitive value no classifier matches is shown as it is in a nearby
  sample (see above).
- Keyword-anchored classifiers miss values without their keyword. That is
  the trade for fewer false positives.
- Someone determined to get data out can encode or encrypt it first.
  Content inspection catches mistakes and casual misuse, not every
  adversary.
