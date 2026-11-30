# Bundled data

The brand marks website icons fall back on are in `crates/platform/data` (its README).

## `sites-totp.txt` and `sites-passkeys.txt`

The sites that offer two-step sign-in with one-time codes, and those that take passkeys, which
Password health compares a login's websites with, offline (`src/site_lists.rs`). One line per
domain: the domain, a tab, and the page that says how to turn it on (https only, may be empty).
Written by `tools/site-lists/update.ps1`, run by hand; the apps never fetch them.

- **`sites-totp.txt`:** data sourced from [2FA Directory](https://2fa.directory/) by
  [2factorauth](https://github.com/2factorauth/) (`https://api.2fa.directory/v4/totp.json`),
  under the [MIT License](https://github.com/2factorauth/twofactorauth/blob/master/LICENSE.md).
- **`sites-passkeys.txt`:** data sourced from
  [Passkeys Directory](https://passkeys.2fa.directory/) by
  [2factorauth](https://github.com/2factorauth/)
  (`https://passkeys-api.2fa.directory/v1/supported.json`, with each site's other domains), under
  [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/).
  Changed: only the domains and the documentation links are kept.

## `banks-br.txt` and `banks-bic.txt`

What names and draws a bank account from its bank's code (`src/bank.rs`): one line per bank,
its code, a tab, its name, a tab, its colour (`#RRGGBB`, the monogram's) and a tab and its
website's domain (its icon, fetched from that site only while Website icons is on). Colour and
domain only for the banks most people have; empty for the others.

- **`banks-br.txt`:** Brazil's banks by their COMPE code, every participant of the STR with
  one: an extract (code and name) of the Banco Central do Brasil's "Lista de Participantes do
  STR" (`https://www.bcb.gov.br/content/estabilidadefinanceira/str1/ParticipantesSTR.csv`),
  published on its open data portal under the
  [Open Data Commons Open Database License (ODbL) 1.0](https://opendatacommons.org/licenses/odbl/1-0/).
  The extract is a database of its own under the ODbL (its head says so, with the date it was
  taken). Changed: only the code and the name are kept, the names of the best known shortened,
  with their colours and domains added, by `tools/site-lists/update.ps1` (run by hand; the apps
  never fetch it).
- **`banks-bic.txt`:** a short list kept by hand of common banks outside Brazil, by the first
  six characters of their BIC (bank and country).

## `eff_large_wordlist.txt`

- **Source:** Electronic Frontier Foundation,
  <https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt>
  (announced in <https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases>)
- **License:** [Creative Commons Attribution 3.0 United States (CC BY 3.0 US)](https://creativecommons.org/licenses/by/3.0/us/)
  — © Electronic Frontier Foundation. Used without modification.
- **SHA-256:** `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e`
- **Contents:** 7,776 words (5 dice rolls each), 12.925 bits of entropy per word.

Verified on download: 7,776 unique dice codes and words, every line `ddddd<TAB>word`, and an
exact match with an independently published copy of the list.
