# URL Risk Analyzer

A Flask-based web application that analyzes URLs for potential security risks in real-time. It leverages the Google Gemini API for intelligent threat assessment, integrates with the VirusTotal API for malware detection, and extracts key domain features to determine if a link is legitimate, phishing, or a scam.

## 🚀 Features

* **AI-Powered Analysis:** Uses Google Gemini (defaulting to the fast `gemini-2.5-flash-lite` model) to assess URL context and provide a risk verdict and score.
* **VirusTotal Integration:** Scans URLs against dozens of antivirus engines to detect malicious or suspicious flags.
* **Domain Feature Extraction:** Automatically calculates:
  * URL length and dot count (common indicators of phishing).
  * Registered domain extraction.
  * Domain age calculation using WHOIS lookups (newly registered domains are often higher risk).
* **Short URL Detection:** Identifies links from common link shorteners (like bit.ly, tinyurl) which are frequently used to hide malicious destinations.
* **REST API Endpoint:** Includes a `/analyze` POST endpoint that returns strict JSON data for easy integration with front-end dashboards.

## 🛠️ Tech Stack

* **Backend:** Python, Flask
* **AI/LLM:** Google Generative AI (Gemini)
* **Security Scanners:** VirusTotal API v3
* **Utilities:** `whois`, `tldextract`, `python-dotenv`, `requests`

## ⚙️ Prerequisites & Setup

To run this application locally, you will need Python installed and two API keys.

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/yourusername/URL-Detector.git](https://github.com/yourusername/URL-Detector.git)
   cd URL-Detector


Install Required Libraries:
It is recommended to use a virtual environment. Install the dependencies via pip:

Bash
pip install -r requirements.txt
(Ensure your requirements.txt includes: flask, google-generativeai, requests, python-whois, tldextract, python-dotenv)

Configure Environment Variables:
You must set up your API keys to use the analysis tools.
Create a file named .env in the root directory and add the following lines:

Code snippet
# .env file
GOOGLE_API_KEY=your_gemini_api_key_here
VT_API_KEY=your_virustotal_api_key_here
⚠️ Important: Never commit your .env file to version control. Ensure it is listed in your .gitignore file.

💻 How to Run
Start the Flask development server:

Bash
python app.py
The application will start running, typically at http://0.0.0.0:5000 or http://127.0.0.0:5000.

Open your browser and navigate to the local address to view the web interface.

📡 API Usage
You can interact with the backend directly by sending a POST request to the /analyze endpoint.

Request:

JSON
POST /analyze
Content-Type: application/json

{
  "url": "[http://example.com](http://example.com)"
}
Response:

JSON
{
  "verdict": "legitimate",
  "score": 85,
  "original_url": "[http://example.com](http://example.com)",
  "reasons": ["Domain is well established", "No malicious flags detected"],
  "features": {
    "url_length": 18,
    "dot_count": 1,
    "registered_domain": "example.com",
    "domain_age_days": 10540
  },
  "virustotal_results": { ... },
  "short_url_info": {
    "is_shortened": false,
    "provider": null
  }
}
