# Vendored word lists

## `eff_short_wordlist_1.txt`

EFF's "short wordlist #1" — 1296 words (6^4, four dice rolls), each 3–5
characters, chosen to be short, common, and unambiguous to type. Used by
`cli.py`'s `generate_lab_password()` to build the Lab Password.

- **Source**: <https://www.eff.org/files/2016/09/08/eff_short_wordlist_1.txt>
- **Published with**: Joseph Bonneau, "Deep Dive: EFF's New Wordlists for
  Random Passphrases", Electronic Frontier Foundation, 2016.
  <https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases>
- **Licence**: EFF publishes its site content under Creative Commons
  Attribution (CC BY 3.0 US) — see <https://www.eff.org/copyright>.

Vendored verbatim, including the leading dice-roll column (`1111\tacid`),
rather than reformatted into a Python list. Keeping the file byte-identical to
what EFF publishes means the citation above can be checked against the
original, which a hand-transcribed copy could not support.

Replaces a hand-rolled 100-word list previously embedded in `cli.py`. The
reason for the swap is entropy: three words from 100 is ~19.9 bits, three from
1296 is ~31.0 bits, and EFF's list was designed for exactly this purpose by
people who studied the typability trade-off properly. The 3-words-plus-2-digit
passphrase shape is unchanged — see `docs/adr/0001` in the hub repo for why the
Lab Password is a passphrase rather than random hex.
