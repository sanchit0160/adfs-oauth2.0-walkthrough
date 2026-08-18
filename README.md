# Interactive OAuth 2.0 & OIDC Learning Lab

Welcome to the Interactive Single Sign-On (SSO) Learning Lab! This project is a fully functioning Python FastAPI application designed to teach the inner workings of OAuth 2.0 and OpenID Connect (OIDC) through a hands-on, highly visual, step-by-step experience.

Instead of hiding the complex authentication handshakes behind a black-box library, this application intercepts and pauses the flow at every critical juncture, exposing exactly what data is being transmitted, why it is secure, and how it is cryptographically verified.

## Features

- **Phase 1: Architecture Setup** - Understand the roles of the Client Application, Identity Provider (ADFS), and the user.
- **Phase 2: Front-Channel Redirect** - Inspect the exact URL parameters (`client_id`, `response_type`, `scope`, `redirect_uri`, `state`) sent to the Identity Provider through the user's browser, and learn how CSRF protection works.
- **Phase 3: Back-Channel Token Exchange** - See how the temporary Authorization Code is securely traded for access tokens via a direct Server-to-Server connection, protecting the `client_secret`.
- **Phase 4: JWT Anatomy & Decoding** - Break apart the massive Base64-encoded `id_token` into its Header, Payload, and Signature. Learn how to read Active Directory claims (`upn`, `aud`, `iss`, `exp`).
- **Phase 5: Single Sign-Out** - Understand the critical security difference between a local application logout and a global Identity Provider session termination.

## Prerequisites

- **Python 3.8+**
- An Active Directory Federation Services (ADFS) server (or any OIDC-compliant Identity Provider) configured for this application.

### Identity Provider Setup
Before running the application, you must configure an **Application Group** (or App Registration) in your Identity Provider (ADFS, Azure AD, Auth0, etc.) with the following settings:
1. **Application Type:** Server Application / Web Application (Confidential Client)
2. **Client ID:** Generate or specify a Client ID (matches `CLIENT_ID` in `main.py`)
3. **Client Secret:** Generate a Client Secret (matches `CLIENT_SECRET` in `main.py`)
4. **Redirect URI / Callback URL:** `http://localhost:8080/oauth2/callback`
5. **Post Logout URI:** `http://localhost:8080/`
6. **Scopes:** Ensure `openid` and `allatclaims` (if using ADFS) are granted.

> **Note:** The application currently points to `https://adfs.lab.local`. If you are using a different Identity Provider, you MUST update `ADFS_AUTHORIZE_URL`, `ADFS_TOKEN_URL`, and `ADFS_LOGOUT_URL` in `main.py`.

## Installation

1. **Clone or Download the Repository**
2. **Open a Terminal / Command Prompt** in the project directory.
3. **(Optional but recommended)** Create a virtual environment:
   ```bash
   python -m venv venv
   # On Windows:
   venv\Scripts\activate
   # On macOS/Linux:
   source venv/bin/activate
   ```
4. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

## Running the Application

Start the FastAPI server using Uvicorn:

```bash
uvicorn main:app --host 0.0.0.0 --port 8080 --reload
```

Once the server is running, open your web browser and navigate to:
**http://localhost:8080/**

## Project Structure

- `main.py`: The core FastAPI backend. It contains the hardcoded route definitions that explicitly handle the OAuth 2.0 state machine, session management, and HTTP requests.
- `templates/`: Contains all the HTML views for the application. The UI is built with Tailwind CSS and features a premium glassmorphic design language.
  - `phase1.html`
  - `phase2.html`
  - `phase2_callback.html`
  - `phase3.html`
  - `phase3_result.html`
  - `phase4.html`
  - `phase5.html`

## Security Warning

**This application is built strictly for EDUCATIONAL PURPOSES.** 
To allow you to inspect the flow, several security best-practices are intentionally bypassed (e.g., hardcoded client secrets, disabling SSL verification on `httpx`, and manual JWT decoding without strict cryptographic signature validation). **Do not use this code in a production environment.**
