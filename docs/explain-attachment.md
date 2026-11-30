# Explain this attachment

In **Findings**, select an attachment and press **Explain this attachment**, Enter, or double-click. Selecting a file in the **Attachments** tree opens the same explanation beside it. Use **Show evidence** for an observation and **Technical details** for Info observations and identity. Use **Back to Decision** to return to your review. The panel shows the file's detected format, size, SHA-256, declared extension, and whether the declared and detected types differ. It lists observations and their locations, followed by the limits of the inspection. A file discovered only by Explain is marked **(found by Explain)** and can be selected like any other attachment.

**Copy (Sandbox only)** copies the displayed text inside the Sandbox. **Ctrl+S** writes the same text in the saved report. If you enabled report export in the launcher, the files also go to the host's `Reports` folder. The recommendation stays in **Decision**. When Explain finds an additional High observation, the Decision tab and saved report say how many the recommendation does not use and the tab can open the first one.

Sample text is quoted and clipped. Control and direction characters are shown as escapes. Addresses are defanged, for example `hxxps://files[.]example/review`. A location follows the Findings path format, such as `Message 1 > "archive.zip" > "file.lnk"`, and can name an internal part, file offset, decoded stream, or text character position. Filename and suffix are sample data. A hash appears only when QRA had the bytes to compute it.

## How to read coverage

| Status | What it means |
|---|---|
| **Parsed** | QRA read the supported structure or text within its limits. The limitations still apply. |
| **Partially parsed** | QRA hit a size, count, compression, depth or time limit, encountered malformed structure, or found a part it could not read. The reason and the location are included. |
| **Not parsed** | QRA had no structural reader for the detected format. Hashes and a bounded printable-text scan may still be available. |

The four severity words use the same order as Findings, from **High** through **Medium**, **Low**, and **Info**. Info describes a structure or a value that helps identify the file. Findings with an existing MITRE ATT&CK mapping carry that tag. **No strong indicators found. This is not a safe verdict.** If you need deeper inspection, consider **Submissions in the Microsoft Defender portal** as a human decision. QRA never submits a file.

## What the readers cover

| Format | What QRA reads | Limits |
|---|---|---|
| PNG, JPEG, GIF | Chunk, segment or block boundaries and bytes following the image end. PNG dimensions and bounded text metadata | QRA does not decode pixel content. Trailing bytes are inspected as a child within the shared limits. |
| Windows PE | DOS and PE signatures, machine, subsystem, section table and bounded entropy, import table, CLR entry, trailing data, Authenticode entry and claimed timestamp | Import names describe capabilities. QRA does not decompile code or establish signature validity. The timestamp comes from the file header and can be changed. |
| Shell Link | Header and CLSID, supported LinkInfo paths and StringData fields for target, arguments, working directory and icon | QRA does not resolve a Windows target ID list, follow shortcuts or run targets. Target paths can be incomplete. |
| ZIP, OOXML, JAR, APPX/MSIX | ZIP structure and subtype markers. Office XML and relationship parts, VBA and embedded-object names, DDE and external references | Subtypes are based on package members. Document type declarations block XML parsing of that part. Binary Office components and encrypted parts without a password can leave gaps. |
| OLE compound files | Allocation and directory records, stream names, macro storage, embedded object and encryption markers | Macro source code is not decompressed. QRA does not decode arbitrary stream contents. |
| PDF | Named markers and hex escapes, literal URI values, and Flate streams that fit the limits | Effects depend on the document structure. Co-occurrence is evidence of nearby markers. Embedded file bytes, encrypted content and streams using other filters can leave gaps. |
| Script and markup | JS, JSE, VBS, VBE, WSF, HTA, PS1, BAT/CMD, HTML and SVG using supported signatures and source markers, including UTF-16 with a BOM | Text markers can occur in comments or inactive code. QRA does not interpret obfuscated source. Base64 is decoded only for signature inspection and bounded file parsing. |
| ISO 9660 and Joliet | Volume descriptors, directory records and file extents. Common extents in both trees are shown under their Joliet names | UDF-only images, multi-extent and interleaved records are reported as inspection gaps. QRA does not mount images. |
| OneNote | Section signature and embedded objects delimited by matching markers and a bounded size | QRA does not resolve the revision tree or original object filenames. |
| RTF, nested MIME, and other types | Existing RTF control-word checks and MIME attachment walk. For unsupported types, hashes and bounded printable strings and addresses | QRA does not render RTF or inspect arbitrary embedded OLE in RTF. Unsupported formats may expose only metadata. |

The existing limits give precedence to the message review. Explain uses the remaining 256 MiB decoded-data budget and the same nesting limit of four. New archive members are bounded by the existing 40 MiB entry limit and ZIP compression guard. Text and PDF streams are bounded at 6 MiB for their scans, with an additional decoded-output and ratio cap for Flate. Directory and child inventories have count limits. Explain stops cooperatively at 500 seconds from the start of inspection and records **Time budget reached** for unfinished nodes. The review window's process stop is at 600 seconds.

## Indicator catalog

Each row describes the evidence needed to emit the indicator. A severity range means the existing finding uses the severity appropriate to its context. The **Where** value and any recorded offset or internal part identify the observation in the report.

### Identity and containers

| ID | Severity | Meaning and evidence |
|---|---|---|
| `TYPE_MISMATCH` | High or Medium | The declared suffix and a recognized format disagree. Requires the suffix and signature or subtype. |
| `MIME_MISMATCH` | High | An executable was declared as a non-application MIME part. Requires the MIME declaration and legacy executable detection. |
| `RISKY_EXT` | High | The suffix is associated with active content or a file that can run code. Requires the declared suffix. |
| `EXECUTABLE` | High | The checks found an executable signature or prefix. An Explain-only PE requires confirmed DOS and PE headers. |
| `DOUBLE_EXT` | High | A decoy suffix precedes an active or archive suffix. Requires both suffixes. |
| `RLO_NAME` | High | The filename contains a direction-control character. Requires that character in the original name. |
| `ZW_NAME` | Medium | The filename contains an invisible character. Requires a zero-width character. |
| `PADDED_NAME` | Medium | The filename contains a long run of whitespace. Requires a name with the padding pattern. |
| `TRAILING` | Low | The filename ends in space or dot. Requires that final character. |
| `PATH_TRAVERSAL` | Medium | An entry name suggests an absolute or parent path. Requires a path pattern in the name. |
| `ZIP_SUBTYPE` | Info | A ZIP member identifies a package family. Requires the Office content types file, JAR manifest, or APPX/MSIX manifest marker. |
| `ZIP_BOMB` | Medium | An archive entry exceeds the compression guard. Requires declared packed and unpacked sizes. |
| `DEEP_NESTING` | Medium | The existing walk reached its archive nesting limit. Requires the archive's depth and rejection. |
| `ENCRYPTED_ARCHIVE` | High or Medium | One or more entries are encrypted. Requires archive entry flags. |
| `PADDED_FILE` | Medium | An archive member has unusual size or compression. Requires the size metadata. |
| `OVERSIZE` | Medium | A size limit prevented inspection. Requires the known or declared size. |
| `BAD_ARCHIVE` | Medium | The ZIP structure could not be opened. Requires the ZIP check failure. |
| `ARCHIVE_TYPE` | Medium | The declared suffix identifies an archive outside the legacy unpacker. Requires the suffix. |
| `UNINSPECTED_ARCHIVE` | Medium | The signature identifies an archive that was outside the unpacker. Requires the magic bytes. |
| `UNREADABLE_ENTRY` | Low | The ZIP listed an entry that could not be read. Requires the failed entry read. |
| `UNUSUAL_EXT` | Medium | The declared suffix is associated with an uncommon active format. Requires the suffix. |
| `DECODE_FAIL` | Low | The attachment could not be decoded. Requires a failed MIME attachment read. |
| `NESTED_EMAIL` | Low | The attachment contains an inner email. Requires a recognized message structure. |
| `MSG_ATTACHED` | Medium | OLE contains an Outlook message marker. Requires the Outlook stream-name marker. |
| `TNEF` | Low | The file can wrap attachment data in the TNEF format. Requires TNEF magic bytes. |
| `DISK_IMAGE` | High | The legacy check recognized a disk image. Requires ISO or VHD identification bytes. |
| `ISO_FILE_ENTRY` | Info | The ISO lists a file and its size. Requires a bounded directory record. |
| `ISO_JOLIET` | Info | The image declares a Joliet Unicode directory. Requires its supplementary descriptor and escape sequence. |
| `ONENOTE` | High | The legacy check recognized a OneNote section. Requires a OneNote header prefix. |
| `ONENOTE_EMBEDDED_FILE` | Medium | The section contains an embedded file object. Requires the declared size and matching object markers. |
| `CHM` | High | The help file can carry active content. Requires the CHM signature. |

### PE and shortcuts

| ID | Severity | Meaning and evidence |
|---|---|---|
| `PE_HEADER` | Info | Identifies the machine and subsystem. Requires DOS/PE signatures and bounded header fields. |
| `PE_SECTION` | Info | Describes section layout and the entropy of bytes examined. Requires a valid file range. |
| `PE_CLAIMED_TIMESTAMP` | Info | Gives the claimed compile time. Requires the COFF timestamp field. |
| `PE_IMPORT_DOWNLOAD` | Medium | The import table names an API that can retrieve data. Requires the named import. |
| `PE_IMPORT_PROCESS_EXECUTION` | Medium | The import table names an API that can start a process. Requires the named import. |
| `PE_IMPORT_INJECTION` | Medium | Several imports can work together to write into or start work in another process. Requires a process memory write API and a corroborating import. |
| `PE_IMPORT_PERSISTENCE` | Medium | The import table names an API that can change registry values or service configuration. Requires the named import. |
| `PE_IMPORT_CRYPTO` | Info | The import table names an API for cryptographic operations. Requires the named import. |
| `PE_DOTNET` | Info | The program has a .NET CLR header. Requires the mapped CLR data directory and bounded header. |
| `PE_OVERLAY` | Info | There are extra bytes after the last section, separate from the certificate table. Requires the headers, section extents and file size. |
| `PE_AUTHENTICODE_PRESENT` | Info | The file contains an Authenticode blob. Requires a bounded PE certificate entry of the expected type. |
| `INSTALLER` | High | The compound file was declared as a Windows Installer package. Requires OLE detection and an installer suffix. |
| `LNK` | High | The legacy check recognized a Shell Link prefix. Requires the shortcut identification bytes. |
| `LNK_TARGET` | Info | The shortcut contains a path that can locate its target. Requires bounded LinkInfo or RelativePath data. |
| `LNK_ARGUMENTS` | Info | The shortcut declares command-line arguments. Requires the StringData arguments field. |
| `LNK_WORKING_DIRECTORY` | Info | The shortcut declares a working directory. Requires the StringData working directory field. |
| `LNK_ICON_LOCATION` | Info | The shortcut declares a location for its icon. Requires the StringData icon field. |
| `LNK_LOLBIN` | Medium | The target name matches a Windows utility that can execute commands or load code. Requires its name in a target path. |
| `LNK_ENCODED_COMMAND` | High | A shortcut targets PowerShell with an encoded-command option. The observation records the two fields' byte offsets separately. |
| `URL_SHORTCUT` | High | A shortcut can open a remote address. Requires the shortcut suffix or internet shortcut header marker. |

### Office, PDF and RTF

| ID | Severity | Meaning and evidence |
|---|---|---|
| `MACROS` | High | The document has VBA evidence. Requires a `vbaProject.bin` package part or a legacy VBA marker. |
| `MACRO_CT` | High | An Office package declares a macro-enabled type. Requires that content type in the content types part. |
| `REMOTE_TEMPLATE` | High | An external Office relationship can load content such as a remote template. Requires the relationship type, external mode and target. |
| `OOXML_EXTERNAL_REL` | Low | A relationship points outside an Office package. Requires an external mode and target in a relationship part. |
| `OOXML_DOCTYPE` | Medium | An XML part was excluded from parsing due to a document type declaration. Requires the declaration marker in the part. |
| `DDE` | High | A document field uses Dynamic Data Exchange. Requires a DDE instruction or a legacy field marker. |
| `OLE_EMBED` | Medium | The Office package has an embedded object part. Requires the embedding member name. |
| `ACTIVEX` | Medium | The Office package has ActiveX parts. Requires the member-name pattern. |
| `EXTERNAL_LINKS` | Low | The workbook has external-link parts. Requires the member-name pattern. |
| `OLE_DIRECTORY_ENTRY` | Info | A compound-file directory lists a stream or storage. Requires a bounded directory record. |
| `OLE_MACRO_STORAGE` | Medium | The directory has a macro-associated name. Requires `Macros`, `VBA` or `_VBA_PROJECT`. |
| `OLE_OBJECT_POOL` | Medium | The directory lists storage for embedded objects. Requires `ObjectPool`. |
| `OLE_PACKAGE` | Medium | The directory or scan has an embedded-file stream marker. Requires `Ole10Native`. |
| `OLE_ENCRYPTED_PACKAGE` | Medium | The directory lists an encrypted package stream. Requires `EncryptedPackage`. |
| `EQUATION` | High | The attachment has an Equation Editor reference. Requires the OLE or RTF marker. |
| `XLM` | High | The legacy check found workbook and Excel 4.0 macro markers. Requires both markers. |
| `PDF_KEYWORD_COUNTS` | Info | Lists recognized PDF names and counts in the scanned region. Requires their literal or decoded name tokens. |
| `PDF_JS` | Medium | The PDF contains JavaScript markers. Requires `/JS` or `/JavaScript`. |
| `PDF_AUTO_JS` | High | JavaScript markers and automatic action markers co-occur. Requires a JavaScript name and `/OpenAction` or `/AA`. |
| `PDF_LAUNCH` | High | The PDF contains a launch action marker. Requires `/Launch`. |
| `PDF_EMBEDDED` | Medium | The PDF contains an embedded-file marker. Requires `/EmbeddedFile`. |
| `PDF_FORM` | Medium | The PDF has a submit marker or form and URI markers. Requires `/SubmitForm` or the legacy `/AcroForm` and `/URI` combination. |
| `PDF_ENCRYPTED` | Low | Encryption can conceal other PDF content. Requires `/Encrypt`. |
| `PDF_OBFUSCATED` | Medium | PDF names contain hex escapes. Requires a `#` escape in a name. |
| `PDF_GOTOR` | Low | The PDF has an action for another document. Requires `/GoToR`. |
| `PDF_LURE` | Low | The legacy scan found a link marker and few page markers in a small PDF. Requires the markers and size. |
| `PDF_URI` | Low | The PDF contains an address that an action can reference. Requires a literal value after a URI name. |
| `PDF_OBJECT_STREAM` | Info | The PDF declares a stream that packs objects together. Requires `/ObjStm`. |
| `PDF_FLATE_STREAM` | Info | A Flate stream was decoded within the limits. Requires the filter, bounded stream data, and completed decompression. |
| `RTF_OBJECT` | High | RTF has an embedded or linked object marker. Requires an object control word. |
| `RTF_OBJUPDATE` | High | RTF contains an object update marker. Requires the update control word. |

### Source, markup and text

| ID | Severity | Meaning and evidence |
|---|---|---|
| `SCRIPT` | High | A script specifies its interpreter. Requires the shebang marker. |
| `HTML_ATTACHMENT` | Medium | The attachment has browser markup. Requires HTML or SVG detection or the existing declared-type check. |
| `HTML_SMUGGLING` | High | The markup combines file construction and download or decoding patterns. Requires the matched browser primitives. |
| `CRED_FORM` | High | The markup contains a password input. Requires a password field. |
| `FORM_ACTION_OVERRIDE` | Medium | A submit button in a password form names a different host than the form. Requires a host in both `action` and `formaction`. |
| `REDIRECT` | Medium or Low | The markup contains an automatic redirect pattern. Requires a refresh directive or location setter. |
| `IFRAME` | Medium | The markup includes a frame or embed element. Requires the parsed tag. |
| `SCRIPT_IN_ATTACHMENT` | Medium | The markup contains a script block. Requires the script tag. |
| `OBFUSCATED_SCRIPT` | High | The legacy check found a block using decoder markers. Requires a script block and decoder patterns. |
| `SVG_ACTIVE` | High | SVG includes script, a load handler, or embedded HTML. Requires the corresponding markup. |
| `ZERO_WIDTH` | Low | The markup contains repeated invisible characters. Requires the padding pattern. |
| `SCRIPT_DYNAMIC_CODE` | Medium | The text contains a function that can interpret text as code. Requires `eval` or `Function`. |
| `SCRIPT_OBFUSCATION` | Medium | The text contains a function that can reconstruct encoded text. Requires `atob` or `fromCharCode`. |
| `SCRIPT_AUTOMATION` | Medium | The text refers to Windows automation. Requires `ActiveXObject` or `WScript.Shell`. |
| `SCRIPT_ENCODED_COMMAND` | High | The text contains launcher and encoded-option markers in the same bounded window. The observation records each marker's character offset. |
| `EMBEDDED_BLOB` | Medium | The attachment contains a long encoded block. Requires the encoded character pattern and its length. The new scan also records entropy. |
| `BASE64_PAYLOAD_TYPE` | Medium or Info | A decoded block starts with a recognized signature. Requires bounded base64 decoding and the child signature. Executable or script types use Medium. |
| `IMAGE_TRAILING_DATA` | Medium | Bytes follow the structural end of the image. Evidence includes the offset, length and leading bytes. |
| `PNG_DIMENSIONS` | Info | Width and height from the PNG image header. |
| `PRINTABLE_STRING` | Info | The inspected bytes contain readable text. Requires a bounded printable run. |
| `ATTACHMENT_URL` | Info | The inspected text contains a URL. Requires the URL pattern. |
| `ATTACHMENT_DOMAIN` | Info | The inspected text contains a domain-like name. Requires the domain pattern. |
| `ATTACHMENT_IP` | Info | The inspected text contains an IPv4 or IPv6 address. Requires a valid address literal. |

## Where a password form sends

QRA reads a form's `action`, the `formaction` of its submit buttons and `<base href>`, and applies the rules a browser follows to decide which
address would receive the password. Only that address becomes a block candidate because of the form. An address can still be proposed for another
reason, for example when it is also an ordinary link or looks like your domain.

Known limitations:

- **Scripts.** A script can set or change the destination when the form is sent. QRA does not run scripts, so it cannot see that address.
- **Redirects and link wrappers.** When the destination is a redirect or a security link wrapper, the address behind it is listed in **URLS** but
  does not become a block candidate because of the form.
- **Forms without a button.** QRA treats the form's `action` as a destination even where a browser would need a script to send the form. This
  errs toward listing an address.
- **Mismatch warning.** `FORM_ACTION_OVERRIDE` compares two host names. It does not appear when the form has no `action` or either address has no
  readable host.
