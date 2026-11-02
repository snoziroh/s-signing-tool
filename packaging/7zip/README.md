# Bundled 7-Zip extractor (app-local)

This directory contains the console extractor used by the USB-embedded
middleware path. It is an unmodified copy of the official 7-Zip 26.05 x64
console package:

| File | SHA-256 |
|---|---|
| `7z.exe` | `94205cfc054dd3bbeb978905bc619a65b3f04e9e73bb2717841110b6f46d962e` |
| `7z.dll` | `78bf6b668d75801e3aa180b4ccb16e6d8395fba80dec8a065055bb6f8dfabb82` |
| `License.txt` | `519ac0a4bded9c18ea02e0afb71f663d8c47373bd9facd3ac96a79f51d77765d` |

`7z.exe` and `7z.dll` are copied next to the application under
`resources/7-Zip/` by the packaging scripts. The resolver accepts this origin as
`AppLocal`; a user-installed 7-Zip is still rejected as a production backend.

The extractor is invoked with only the `l` (list) and `x` (extract) verbs. The
installer itself is never executed.

## Licence and corresponding source

7-Zip is licensed under the GNU LGPL (with the unRAR restriction for some code
in `7z.dll`). See `License.txt` and `SOURCE-OFFER.md`. Redistributions in binary
form must reproduce the licence information from `License.txt`.
