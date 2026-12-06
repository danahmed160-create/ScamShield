# ScamShield 🛡️

**A browser-based scam detection tool that helps identify suspicious URLs, messages, and emails.**

ScamShield combines rule-based detection with optional Gemini AI analysis to identify common phishing patterns, social engineering tactics, and potential online scams.

## Features

- **URL Scanner:** Checks suspicious links for unusual domains, impersonation patterns, insecure connections, and suspicious keywords.
- **Message Scanner:** Identifies urgency, authority impersonation, OTP requests, financial pressure, and other scam indicators.
- **Email Scanner:** Detects suspicious language, credential requests, and potentially risky attachment references.
- **Threat Scoring:** Generates a risk score from 0–100.
- **Threat Classification:** Categorizes results as Low Risk, Suspicious, or High Risk.
- **Red Flag Explanations:** Explains why specific indicators were detected.
- **Safety Recommendations:** Provides practical precautions based on scan results.
- **Dashboard:** Displays scan statistics and recent analysis history.
- **AI Analysis:** Offers optional additional analysis using Google's Gemini API.

## Technologies Used

- HTML5
- CSS3
- JavaScript
- Google Gemini API

## How It Works

1. Select URL, Message, or Email.
2. Enter the suspicious content.
3. Click the Scan button.
4. Review the threat score, classification, detected indicators, and safety recommendations.
5. If configured and available, review the additional Gemini AI analysis.

## Running Locally

1. Clone or download this repository.
2. Open the project folder in Visual Studio Code.
3. Configure your Gemini API key in `config.js` if you want to use AI analysis.
4. Open `index.html` in your browser, preferably using the VS Code Live Server extension.

## Project Structure

```text
ScamShield/
├── index.html
├── style.css
├── script.js
├── config.js
├── .gitignore
└── README.md
```

## Important Limitations

- ScamShield uses heuristic detection and does not guarantee that a website, message, or email is safe.
- A low-risk score does not mean content is legitimate.
- The scanner does not independently verify every URL against live threat-intelligence databases.
- Gemini AI analysis requires a valid API key and may be affected by API quotas.
- When Gemini analysis is enabled, submitted content is sent to Google's API for processing.
- Scan history and dashboard statistics are temporary and reset when the page is refreshed.
- The current browser-based API-key setup is intended for local development. A public deployment requires a secure backend or another protected API integration.

## Future Improvements

- Integration with real-time threat-intelligence sources.
- Improved phishing and domain detection.
- Secure backend for AI requests.
- Persistent scan history.
- Expanded scam detection patterns.

## Disclaimer

ScamShield is an educational cybersecurity project intended to help users recognize potential online scams. It should not replace independent verification or professional security tools.

## Author

Developed as a cybersecurity project to explore phishing detection, social engineering awareness, and AI-assisted threat analysis.