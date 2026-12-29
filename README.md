# ScamGuard

Privacy-first scam awareness and phishing triage, designed for Sri Lankan and international users. The Cyber Intelligence interface uses a charcoal-and-lime investigation workspace with a light-mode alternative.

## Features
- Suspicious message and URL analysis with explainable risk indicators.
- Local QR image decoding, screenshot OCR (English and Sinhala), and editable extracted text.
- Experimental, synthetic-training-data topic classifier; not a fraud prediction model.
- Bilingual UI, dark mode, local scan summaries and JSON export.
- Optional live threat intelligence: Cloudflare Families and Quad9 secure DNS domain verdicts, plus SHA-256 exact URL matches against Phishing.Database active URL feed.
- Community reports via public GitHub Issues (human review; do not post private information).
- Downloadable Manifest V3 Chrome-compatible extension, installed unpacked.

## Run locally
Requires Node.js 24, npm and the zip command.
```bash
npm ci
npm test
npm run dev
```
Open the URL shown by Vite. Production: `npm run build` and `npm run preview`. Deploy the project to Vercel (Hobby) for both the Vite output and the bounded `/api/reputation` function. Local Vite-only preview supports offline analysis; live checks require the deployed API or Vercel local development. No secrets, paid API or provisioned database needed. CI runs tests and the production build.

## Security and limitations
Original inputs are processed in the browser; submitted URLs are not visited. Optional live checks send up to three public hostnames and five SHA-256 canonical URL hashes to the same-origin API; DNS providers receive hostnames only. URL hashes can be guessed for known URLs, so live checking is opt-in. No request content is persisted by the application; hosting infrastructure and upstream DNS services have their own logs and privacy policies. OCR assets are bundled locally. Only scan summaries (not message text, image or hosts) are retained on the device. Clear history whenever needed. Heuristic scores are not probabilities and low observed risk does not guarantee safety. The classifier uses small synthetic examples and has not been independently validated. QR/OCR can miss or misread content; review extraction before analysis. Live reputation results are separate from the local heuristic score; no match never means safe. DNS checks are domain-level and cannot identify every malicious path on a legitimate host; the exact URL feed is periodically updated and cached for up to one hour per warm function instance. Each source may be unavailable, rate limited, stale or wrong. Failed checks are not interpreted as safe. The extension remains offline-only. There is no automatic report moderation. GitHub issue submission requires an account and is public. The extension is not published to a browser store.

## Threat-intelligence sources
- [Cloudflare Families secure DNS](https://developers.cloudflare.com/1.1.1.1/setup/)
- [Quad9 secure DNS and block semantics](https://docs.quad9.net/FAQs/)
- [Phishing.Database active URL feed, MIT license](https://github.com/Phishing-Database/Phishing.Database)

The HTTP lookup service accepts validated hostnames and SHA-256 hashes only; fixed provider endpoints, short request deadlines, bounded feed size and a best-effort per-instance rate limit protect free-tier resources. No scanning or visiting submitted links, and no paid providers.

## Official safety resources (reviewed 29 December 2026)
- [Sri Lanka CERT incident reporting](https://cert.gov.lk/report_incident)
- [FTC phishing guidance](https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams)
- [FTC reporting](https://reportfraud.ftc.gov/)

Developed as an independent portfolio project by Dilshan Beligala.
