# SecureLink - Smart URL Security Scanner

SecureLink is a student cybersecurity project designed to analyse URLs and identify potential phishing, malware and other security threats before users visit them.

It combines URL structure analysis with Google Safe Browsing and VirusTotal to provide security verdicts and recommendations.

## Key Features

* Smart URL scanning and validation.
* Google Safe Browsing API integration.
* VirusTotal API integration.
* Phishing and malware detection.
* URL structure analysis.
* Suspicious keyword and brand impersonation indicators.
* HTTP and HTTPS security checks.
* Punycode and IDN lookalike detection.
* Four security verdicts: SAFE, SUSPICIOUS, MALICIOUS and INCONCLUSIVE.
* Scan history dashboard.
* Search and verdict-based filtering.
* Detailed scan results.
* Downloadable PDF security reports.

## Technologies Used

* HTML5, CSS3 and JavaScript
* Python and Flask
* SQLite
* Google Safe Browsing API
* VirusTotal API
* Requests and Python-dotenv

## Project Structure

SecureLink/

* app.py
* requirements.txt
* README.md
* .env.example
* .gitignore
* templates/

  * index.html

## Installation and Setup

1. Open the project folder in PowerShell.
2. Install the required packages:

   py -m pip install -r requirements.txt

3. Create a `.env` file using `.env.example` as a template.
4. Add your own API keys to `.env`.
5. Start the application:

   py app.py

6. Open the application in your browser:

   http://127.0.0.1:5001

## API Configuration

SecureLink supports:

* VIRUSTOTAL\_API\_KEY
* GOOGLE\_SAFE\_BROWSING\_API\_KEY

Keep API keys private. Never upload the `.env` file to GitHub.

## Security Limitations

* A SAFE verdict does not guarantee that a URL is completely safe.
* URL structure checks use heuristic indicators.
* External API availability and quotas can affect scan results.
* Avoid submitting private or sensitive URLs to third-party scanning services.
* SecureLink is intended for educational and defensive cybersecurity purposes.

## Developer

Samuel B.  
Computer Science Engineering Student

Cybersecurity enthusiast interested in network security and practical security solutions.



\## Project Screenshots



\### 1. Home / URL Scanner

!\[SecureLink Home](Secure%20Screenshots/1.png)



\### 2. SAFE Scan Result

!\[SecureLink Safe Result](Secure%20Screenshots/2.png)



\### 3. MALICIOUS Scan Result

!\[SecureLink Malicious Result](Secure%20Screenshots/3.png)



\### 4. Dashboard

!\[SecureLink Dashboard](Secure%20Screenshots/4.png)

