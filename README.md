# ScamGuard

Privacy-first scam awareness and phishing triage, designed for Sri Lankan and international users. The Cyber Intelligence interface uses a charcoal-and-lime investigation workspace with a light-mode alternative.

## Features
- Suspicious message and URL analysis with explainable risk indicators.
- Local QR image decoding, screenshot OCR (English and Sinhala), and editable extracted text.
- Experimental, synthetic-training-data topic classifier; not a fraud prediction model.
- Bilingual UI, dark mode, local scan summaries and JSON export.
- Community reports via public GitHub Issues (human review; do not post private information).
- Downloadable Manifest V3 Chrome-compatible extension, installed unpacked.

## Run locally
Requires Node.js 24, npm and the zip command.
```bash
npm ci
npm test
npm run dev
```
Open the URL shown by Vite. Production: `npm run build` and `npm run preview`. Deploy the Vite output directory `dist` on a static host. No secrets, paid API or database needed. CI runs tests and the production build.

## Security and limitations
Inputs are processed in the browser; submitted URLs are not visited. OCR assets are bundled locally. Only scan summaries (not message text, image or hosts) are retained on the device. Clear history whenever needed. Heuristic scores are not probabilities and low observed risk does not guarantee safety. The classifier uses small synthetic examples and has not been independently validated. QR/OCR can miss or misread content; review extraction before analysis. There is no online reputation lookup, automatic threat feed, or automatic moderation. GitHub issue submission requires an account and is public. The extension is not published to a browser store.

## Official safety resources (reviewed 29 December 2026)
- [Sri Lanka CERT incident reporting](https://cert.gov.lk/report_incident)
- [FTC phishing guidance](https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams)
- [FTC reporting](https://reportfraud.ftc.gov/)

Developed as an independent portfolio project by Dilshan Beligala.
