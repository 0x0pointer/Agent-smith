# Vendored brand fonts

Self-hosted (air-gapped, CSP `default-src 'self'` compatible) web fonts for the NullPointer
visual identity. Served from the `/static/fonts/` mount and declared via `@font-face` at the top of
`dashboard/css/dashboard.css`. Latin subset only, `woff2`.

| Family | Weights | Role | License | Source |
|--------|---------|------|---------|--------|
| **Outfit** | 400/500/600/700 | body / UI text (`--font-body`) | SIL Open Font License 1.1 | Google Fonts |
| **Chakra Petch** | 500/600/700 | display / headings (`--font-display`) | SIL Open Font License 1.1 | Google Fonts |
| **IBM Plex Mono** | 400/500/600 | data / labels / code (`--font-mono`) | SIL Open Font License 1.1 | Google Fonts |

All three are licensed under the **SIL Open Font License, Version 1.1** (<https://openfontlicense.org>),
which permits bundling and redistribution with the application. Copyrights: Outfit © The Outfit Project
Authors; Chakra Petch © Cadson Demak; IBM Plex Mono © IBM Corp. The full OFL text applies to each.
