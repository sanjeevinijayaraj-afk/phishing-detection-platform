# Intelligent Multi-Layer Phishing Detection Platform

An AI-powered web application designed to identify potentially malicious URLs and phishing messages using URL analysis, Google Safe Browsing, Random Forest Machine Learning, and Explainable AI (SHAP).

The platform provides risk assessments, detailed scan reports, user authentication, scan history, and an administrative dashboard.

## Features

### 1. Multi-Layer Phishing Detection
- URL feature analysis.
- Google Safe Browsing threat intelligence integration.
- Random Forest machine learning classification.
- SHAP-based explanations for model predictions.
- Risk classification: LOW, MODERATE, HIGH, CRITICAL, and INCONCLUSIVE.

### 2. Message Analysis
- Scan URLs extracted from SMS, emails, and chat messages.
- Identify suspicious wording such as urgency, password requests, OTP requests, threats, and prize claims.
- Raise caution when suspicious message patterns are detected.

### 3. User Management
- User registration and login.
- Personal scan history.
- Dashboard with scan statistics.
- Individual scan reports.

### 4. Admin Dashboard
- View registered users.
- Monitor user activity and scan statistics.
- Disable, enable, and delete user accounts.
- View flagged domains and audit logs.
- Admin privileges are assigned through server-side commands.

### 5. Security
- Password hashing using scrypt.
- Session protection.
- CSRF protection.
- Rate limiting.
- Content Security Policy.
- Environment-based secret management.
- Model SHA-256 integrity verification.

## Technologies Used

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Frontend | HTML, CSS, JavaScript |
| Machine Learning | Random Forest |
| Explainable AI | SHAP |
| Data Processing | Pandas, NumPy |
| Threat Intelligence | Google Safe Browsing |
| Database | SQLite |
| Deployment Server | Gunicorn |

## Project Structure

```text
phishing-detection-platform/
│
├── backend/
│   ├── app.py
│   ├── config.py
│   ├── database.py
│   ├── manage.py
│   ├── requirements.txt
│   │
│   ├── detection/
│   │   ├── engine.py
│   │   ├── explainable_ai.py
│   │   ├── message_ai.py
│   │   ├── ml_detector.py
│   │   ├── threat_intelligence.py
│   │   └── url_analyzer.py
│   │
│   ├── models/
│   │   └── phishing_model.pkl
│   │
│   ├── routes/
│   │   ├── admin_routes.py
│   │   ├── auth_routes.py
│   │   └── scan_routes.py
│   │
│   └── utils/
│       └── helpers.py
│
├── frontend/
│   ├── index.html
│   ├── script.js
│   ├── style.css
│   └── assets/
│       └── logo.png
│
├── .gitignore
└── README.md
```

## Installation and Local Setup

### Prerequisites
- Python 3.13 or a compatible Python version.
- Git.
- Google Safe Browsing API key.

### Step 1: Clone the repository

```bash
git clone https://github.com/sanjeevinijayaraj-afk/phishing-detection-platform.git
cd phishing-detection-platform
```

### Step 2: Create a virtual environment

```powershell
cd backend
python -m venv .venv
```

### Step 3: Activate the environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### Step 4: Install dependencies

```powershell
pip install -r requirements.txt
```

### Step 5: Configure environment variables

Create a `backend/.env` file and configure the required values:

```env
SECRET_KEY=your_secure_secret_key
SAFE_BROWSING_API_KEY=your_google_safe_browsing_key
```

Use a secret key of at least 32 characters. Never upload `.env` to GitHub.

### Step 6: Start the application

```powershell
python app.py
```

Open:

http://127.0.0.1:5000

## Machine Learning Model

The application includes a pre-trained Random Forest phishing detection model.

The production model was trained using a cleaned dataset containing approximately 234,680 records.

### Internal Test Results

| Metric | Result |
|---|---:|
| Accuracy | 97.06% |
| Precision | 98.25% |
| Recall | 95.10% |
| F1-Score | 96.65% |
| ROC-AUC | 0.99 |

These results represent the model's internal test evaluation. They do not guarantee equivalent performance on previously unseen real-world websites.

### Explainable AI

SHAP is used to explain the Random Forest model's predictions by identifying influential URL features.

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/scan` | Scan a URL |
| POST | `/api/scan/message` | Analyze a message |
| GET | `/api/scan/history` | Retrieve scan history |
| GET | `/api/scan/{id}` | View a scan report |
| DELETE | `/api/scan/{id}` | Delete a scan |
| GET | `/api/dashboard` | Dashboard statistics |
| GET | `/api/health` | Application health status |
| POST | `/api/auth/register` | Register a user |
| POST | `/api/auth/login` | User login |
| POST | `/api/auth/logout` | User logout |
| GET | `/api/auth/me` | Current user information |
| GET | `/api/admin/overview` | Admin overview |
| GET | `/api/admin/users` | List users |
| GET | `/api/admin/audit` | View audit log |

POST and DELETE requests require the `X-Requested-With: PHISHING` header.

## Admin Account Management

Admin privileges must be assigned from the server.

Create an admin account:

```powershell
python manage.py create-admin admin@example.com
```

Promote an existing account:

```powershell
python manage.py make-admin admin@example.com
```

List registered users:

```powershell
python manage.py list-users
```

Remove admin privileges:

```powershell
python manage.py remove-admin admin@example.com
```

Run these commands against the application's configured database.

## Deployment

The application can be deployed using a Python-compatible hosting platform such as Render.

### Build Command

```bash
pip install -r backend/requirements.txt
```

### Start Command

```bash
gunicorn --chdir backend "app:create_app()" --workers 1 --bind 0.0.0.0:$PORT
```

### Environment Variables

Configure the following on the hosting platform:

- `SECRET_KEY`
- `SAFE_BROWSING_API_KEY`
- `MODEL_SHA256`
- `TRUST_PROXY=1`
- `DATABASE_PATH`

The production model is included in the repository. Its default path is `backend/models/phishing_model.pkl`; configure `MODEL_PATH` only if using another location.

Use persistent storage for the SQLite database. Without persistent storage, user accounts and scan history may be lost when the hosting environment is replaced.

Health check endpoint:

`/api/health`

Create the first administrator using the hosting platform's server shell after deployment.

## Important Limitations

- Machine learning predictions can produce false positives and false negatives.
- Some legitimate websites may receive high-risk predictions.
- Model performance on unseen websites may differ from internal test results.
- Google Safe Browsing availability depends on a valid API key and service access.
- Email verification, password reset, and two-factor authentication are not currently implemented.
- Experimental brand-lookalike detection is not included as a production feature.

This platform provides phishing risk assessment and should not be treated as a guarantee that a website is safe.

## Privacy and Security

User accounts and scan history are stored in the application's database. Users should be informed about scan-data storage through an appropriate privacy notice.

Submitted URLs are analyzed as data; the application does not directly visit the submitted websites.

Never commit API keys, `.env` files, database files, or private credentials to a public repository.

## Author

**Sanjeevini Jayaraj**

GitHub: https://github.com/sanjeevinijayaraj-afk

---

*An AI-powered approach to phishing detection using Machine Learning, Threat Intelligence, and Explainable AI.*