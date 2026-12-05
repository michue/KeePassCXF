# KeePassCXF Plugin Design Notes

## Purpose and structure

KeePassCXF is a KeePass file-format plugin for importing and exporting Client Exchange Format (CXF) JSON. The plugin targets .NET Framework 4.8 and integrates through KeePass's `FileFormatProvider` API.

- `CxfFileFormatProvider.cs` advertises import/export support and delegates to the reader and writer.
- `CxfData.cs` contains shared CXF wire-contract data structures used by both import and export.
- `KeePassEntryFields.cs` centralizes KeePass entry field names shared by import and export.
- `CxfImportReader.cs` parses CXF JSON, validates document fields, creates KeePass entries and groups, and reports progress/warnings through `IStatusLogger`.
- `CxfExportWriter.cs` maps KeePass entries and groups to CXF contracts and serializes the document.
- `KeePassCXFPlugin.Tests` contains import/export regression tests and synthetic import fixtures.

Keep the shared CXF wire contracts in `CxfData.cs` and KeePass mapping logic aligned. Extend the shared model rather than duplicating contract types across the reader and writer.

## Import and export behavior

- CXF item IDs and collection IDs are base64url-encoded KeePass UUID bytes when possible. Imported item IDs become entry UUIDs when they decode to a valid non-zero 16-byte UUID. Additional entries created for credentials in the same item receive their own UUIDs.
- Collections map to KeePass groups. Reuse an existing group with the same UUID without overwriting its metadata, and warn when reusing it. If no matching UUID exists, create a group from the imported collection. Collection item links determine the target group for imported entries.
- Export collection hierarchy and entry links. Omit collections and entries under the database's configured Recycle Bin and entry-template group; zero/unset system-group UUIDs do not exclude a group.
- Export an entry when it has a Passkey, BasicAuth, TOTP, non-empty notes, or remaining custom string fields. Skip entries with none of these. Export KeePass notes as a CXF `note` credential, not item `subtitle`; leave item subtitle empty. BasicAuth uses KeePass's standard username/password fields; password values, TOTP secrets, and passkey key material must remain protected in KeePass. Export remaining KeePass strings as one `custom-fields` credential, using the KeePass field name as the label and `concealed-string` for protected values; exclude standard and plugin fields already mapped elsewhere.
- Export KeePass TOTP configuration from `TimeOtp-Secret`, `TimeOtp-Secret-Hex`, `TimeOtp-Secret-Base32`, or `TimeOtp-Secret-Base64`. Exactly one secret field is required; normalize decoded bytes to unpadded uppercase Base32 in CXF and clear temporary secret buffers. TOTP length and period default to 6 and 30; map supported KeePass HMAC-SHA-1/256/512 algorithms to CXF `sha1`/`sha256`/`sha512`. Do not infer CXF TOTP username or issuer from the entry username or title.
- Import the first BasicAuth, Passkey, and TOTP credential onto one base KeePass entry. Import each additional credential of each type as a separate entry with the item's metadata. Warn when an item has multiple credentials of a type. Create no KeePass entry unless at least one credential is valid and importable.
- Validate each credential before creating KeePass entries. Skip a malformed credential with a warning containing the item, credential index, and complete exception; retain valid sibling credentials. Skip an item only for malformed item-level data. After validation, mapping into KeePass entries should not repeat input validation.
- Import TOTP secrets as protected, canonical unpadded Base32 `TimeOtp-Secret-Base32` values. Map TOTP digits, period, and supported SHA-1/256/512 algorithms to KeePass's `TimeOtp-*` fields, validating CXF values before adding entries. Clear temporary decoded TOTP and passkey key buffers.
- CXF TOTP username and issuer are not represented in KeePass's TOTP fields. Ignore them on import and omit them on export rather than conflating them with entry-level username or title.
- Do not use account username or email as a fallback for an entry username. Missing BasicAuth usernames remain empty. A passkey's own username is stored in the plugin's passkey-specific field.
- Import CXF `note` credentials into KeePass notes; concatenate multiple Note credentials with a line containing `---` between values. Ignore item subtitles. Map the entry URL to the first `scope.urls` value and numbered `AndroidApp1..N` KeePass fields to/from `scope.androidApps[].bundleId`. Import the schema-defined Android app certificate object with validated base64url fingerprints; do not export certificate or name because they have no supported KeePass mapping. Warn when multiple scope URLs are present. Omit optional export properties when empty.
- The optional item `favorite` flag is represented in the CXF model but is not used to change KeePass state.
- BasicAuth editable fields use CXF `fieldType` values `string` and `concealed-string`. Exported labels use KeePass's localized strings. Optional editable-field IDs are base64url validated on import; labels are parsed as strings.
- The importer handles `basic-auth`, `passkey`, `totp`, `note`, and `custom-fields` credential types. Note content uses the CXF editable-field type `string`; custom fields are imported onto the item's base entry using their labels as KeePass field names, with generated names for unlabeled values and `concealed-string` protection preserved; unknown field types are ignored as recommended by CXF. Unknown credential types are currently ignored. Keep import validation explicit; during `ParseDocument`, skip a malformed credential with a warning while preserving other valid credentials on the same item. Skip an item only when item-level data is malformed, and skip an account only when account-level data is malformed.

## Security and robustness

- Treat exported passkey private keys and BasicAuth passwords as secrets. Do not log, include in test output, or commit real credential material. Use synthetic test keys and credentials only.
- Validate imported PKCS#8 structure using strict DER rules; retain strict Base64url validation. Use the existing protected KeePass string APIs for secrets and clear temporary decoded key buffers when finished.
- Preserve explicit import/export errors and warnings via KeePass status logging. Import document/header errors are logged and stop the import; malformed accounts skip only that account; malformed collections skip only that collection (including nested collections); malformed item data skips only that item; malformed credentials skip only that credential. Log complete exceptions for these failures. Validate timestamps against the supported date range before applying them to KeePass objects. Avoid success-shaped fallbacks for malformed CXF data.
- CXF optional properties should be omitted when empty; do not emit empty optional metadata just to simplify serialization.

## Testing and development

- Add or update focused tests for wire format, mapping, invalid input, warnings, and credential combinations when changing behavior.
- KeePass has static initialization that can race when tests run in parallel. Run the test executable serially when validating: `src\KeePassCXFPlugin.Tests\bin\Debug\net48\KeePassCXFPlugin.Tests.exe -parallelMode none` (adjust configuration/output path as needed).
- A running KeePass process can lock the plugin DLL in `build\KeePass\plugins`; close KeePass before relying on the post-build copy or testing changes through the running application.

## Commit messages

- Follow the Conventional Commits style used in recent history: `<type>: <short description>` (for example, `feat: add Android app id support` or `refactor: remove problematic encoding and ASN.1 packages`).
- Use a concise, lowercase description with no trailing period. Choose the most specific fitting type, such as `feat`, `fix`, `refactor`, or `test`; use `docs`, `build`, or `chore` for other changes.
- Add a commit body when more context is needed, and keep the subject focused on the primary change.
