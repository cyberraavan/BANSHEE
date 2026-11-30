# Wordlist credits

The files in `wordlists/` (except `starter.txt`) and `banshee-wordlist.txt`
are built from [SecLists](https://github.com/danielmiessler/SecLists)
(danielmiessler and contributors, MIT licence):

- `params`: `Discovery/Web-Content/burp-parameter-names.txt`,
  `Discovery/Variables/awesome-environment-variable-names.txt`
- `headers`: `Discovery/Web-Content/BurpSuite-ParamMiner/lowercase-headers`,
  two small lists under `Miscellaneous/Web/http-request-headers/`
- `vhosts`: `Discovery/DNS/subdomains-top1million-20000.txt`
- `secrets`: `Discovery/Variables/secret-keywords.txt`

The exact source files, their SHA-256 and entry counts are in
`wordlists/manifest.json`. Entries are filtered and regrouped by
`fetch_wordlists.py`; BANSHEE does not claim ownership of the entries
themselves.

If you are an author and want your entries removed, open an issue.
