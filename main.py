import os
import secrets
import json
import base64
import httpx
from urllib.parse import urlencode
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

app = FastAPI()
app.add_middleware(SessionMiddleware, secret_key="super_secret_lab_key")
templates = Jinja2Templates(directory="templates")

# Server-side store for large objects (Tokens exceed 4KB cookie limit)
GLOBAL_LAB_STORE = {}

# ==========================================
# OAUTH 2.0 CONSTANTS
# ==========================================
CLIENT_ID = '5e0a5963-a3db-4788-92c3-be85b9d78513'
CLIENT_SECRET = 'YGGEUW8I9RrJqCpNOffLcNLpc0k4HwtDGbO1Ej24' 

ADFS_AUTHORIZE_URL = 'https://adfs.lab.local/adfs/oauth2/authorize'
ADFS_TOKEN_URL = 'https://adfs.lab.local/adfs/oauth2/token'
ADFS_JWKS_URL = 'https://adfs.lab.local/adfs/discovery/keys'
ADFS_LOGOUT_URL = 'https://adfs.lab.local/adfs/oauth2/logout' # NEW: The Exit Door

# ==========================================
# PHASE 1 & 2: Front-Channel Flow
# ==========================================
@app.get("/")
async def phase1_architecture(request: Request):
    template_data = {
        "client_id": CLIENT_ID,
        "authorize_url": ADFS_AUTHORIZE_URL,
        "token_url": ADFS_TOKEN_URL,
        "jwks_url": ADFS_JWKS_URL,
        "logout_url": ADFS_LOGOUT_URL
    }
    return templates.TemplateResponse(request=request, name="phase1.html", context=template_data)

@app.get("/phase2/build-url")
async def phase2_build_url(request: Request):
    state = secrets.token_urlsafe(16)
    request.session['oauth_state'] = state
    redirect_uri = str(request.url_for('phase3_intercept'))

    params = {
        'client_id': CLIENT_ID,
        'response_type': 'code',
        'redirect_uri': redirect_uri,
        'scope': 'openid allatclaims',
        'state': state
    }
    
    query_string = urlencode(params)
    template_data = {
        "base_url": ADFS_AUTHORIZE_URL,
        "params": params,
        "full_auth_url": f"{ADFS_AUTHORIZE_URL}?{query_string}"
    }
    return templates.TemplateResponse(request=request, name="phase2.html", context=template_data)

@app.get("/oauth2/callback")
async def phase3_intercept(request: Request):
    auth_code = request.query_params.get('code')
    returned_state = request.query_params.get('state')
    original_state = request.session.get('oauth_state')
    
    request.session['auth_code'] = auth_code

    template_data = {
        "incoming_url": str(request.url),
        "auth_code": auth_code,
        "returned_state": returned_state,
        "original_state": original_state,
        "state_valid": (returned_state == original_state)
    }
    return templates.TemplateResponse(request=request, name="phase2_callback.html", context=template_data)

# ==========================================
# PHASE 3: The Back-Channel Exchange
# ==========================================
@app.get("/phase3/prepare-token-request")
async def phase3_prepare(request: Request):
    auth_code = request.session.get('auth_code')
    redirect_uri = str(request.url_for('phase3_intercept'))

    payload = {
        'grant_type': 'authorization_code',
        'client_id': CLIENT_ID,
        'client_secret': CLIENT_SECRET,
        'code': auth_code,
        'redirect_uri': redirect_uri
    }

    template_data = {
        "token_url": ADFS_TOKEN_URL,
        "payload": payload
    }
    return templates.TemplateResponse(request=request, name="phase3.html", context=template_data)

@app.get("/phase3/execute-token-request")
async def phase3_execute(request: Request):
    auth_code = request.session.get('auth_code')
    redirect_uri = str(request.url_for('phase3_intercept'))

    payload = {
        'grant_type': 'authorization_code',
        'client_id': CLIENT_ID,
        'client_secret': CLIENT_SECRET,
        'code': auth_code,
        'redirect_uri': redirect_uri
    }

    async with httpx.AsyncClient(verify=False) as client:
        response = await client.post(ADFS_TOKEN_URL, data=payload)
        token_data = response.json()

    # In OAuth, Authorization Codes are strictly single-use. 
    # If the user reloads this page, ADFS will return a 400 Bad Request error.
    # To prevent overwriting our successful token with an error on page refresh, 
    # we only save it if it's successful.
    if response.status_code == 200:
        GLOBAL_LAB_STORE['token_response'] = token_data
    else:
        # If it failed (likely a refresh), try to load the previously saved successful response
        if 'token_response' in GLOBAL_LAB_STORE:
            token_data = GLOBAL_LAB_STORE['token_response']
            # Fake 200 for the UI since we successfully recovered it from session
            response.status_code = 200

    template_data = {
        "status_code": response.status_code,
        "raw_response": json.dumps(token_data, indent=4),
        "token_data": token_data
    }
    return templates.TemplateResponse(request=request, name="phase3_result.html", context=template_data)

# ==========================================
# PHASE 4: JWT Anatomy (Decoding)
# ==========================================
def decode_base64_url(encoded_string: str) -> dict:
    padding_needed = 4 - (len(encoded_string) % 4)
    padded_string = encoded_string + ("=" * padding_needed)
    decoded_bytes = base64.urlsafe_b64decode(padded_string)
    return json.loads(decoded_bytes.decode('utf-8'))

@app.get("/phase4/decode-jwt")
async def phase4_decode(request: Request):
    token_response = GLOBAL_LAB_STORE.get('token_response', {})
    id_token = token_response.get('id_token', '')

    parts = id_token.split('.')
    if len(parts) != 3:
        return RedirectResponse("/")

    header_raw, payload_raw, signature_raw = parts[0], parts[1], parts[2]
    header_json = decode_base64_url(header_raw)
    payload_json = decode_base64_url(payload_raw)

    # Generically extract the primary user identifier for the UI display
    primary_id = (
        payload_json.get('upn') or 
        payload_json.get('email') or 
        payload_json.get('preferred_username') or 
        payload_json.get('name') or 
        payload_json.get('sub', 'Unknown User')
    )

    template_data = {
        "header_raw": header_raw,
        "payload_raw": payload_raw,
        "signature_raw": signature_raw,
        "header_json": json.dumps(header_json, indent=4),
        "payload_json": json.dumps(payload_json, indent=4),
        "header_dict": header_json,
        "payload_dict": payload_json,
        "primary_id": primary_id
    }
    return templates.TemplateResponse(request=request, name="phase4.html", context=template_data)

# ==========================================
# PHASE 5: Single Sign-Out Lifecycle
# ==========================================
@app.get("/phase5/logout-dashboard")
async def phase5_dashboard(request: Request):
    token_response = GLOBAL_LAB_STORE.get('token_response', {})
    id_token = token_response.get('id_token', '')

    # Build the Global Logout URL. We pass the id_token_hint so ADFS knows exactly who to log out.
    # We also pass post_logout_redirect_uri so ADFS sends them back to the homepage.
    params = {
        'id_token_hint': id_token,
        'post_logout_redirect_uri': str(request.url_for('phase1_architecture'))
    }
    query_string = urlencode(params)
    global_logout_url = f"{ADFS_LOGOUT_URL}?{query_string}"

    template_data = {
        "id_token": id_token,
        "base_logout_url": ADFS_LOGOUT_URL,
        "global_logout_url": global_logout_url
    }
    return templates.TemplateResponse(request=request, name="phase5.html", context=template_data)

@app.get("/phase5/local-logout")
async def phase5_local_logout(request: Request):
    # This ONLY clears the FastAPI session. The browser still has the ADFS enterprise cookie.
    request.session.clear()
    return RedirectResponse(url="/")

@app.get("/phase5/global-logout")
async def phase5_global_logout(request: Request):
    token_response = GLOBAL_LAB_STORE.get('token_response', {})
    id_token = token_response.get('id_token', '')

    # 1. Clear local session
    request.session.clear()
    GLOBAL_LAB_STORE.clear()

    # 2. Redirect the browser to ADFS to destroy the global session cookie
    # We include post_logout_redirect_uri so ADFS knows to bounce the user back to our home page
    params = {
        'id_token_hint': id_token,
        'post_logout_redirect_uri': str(request.url_for('phase1_architecture'))
    }
    query_string = urlencode(params)
    return RedirectResponse(url=f"{ADFS_LOGOUT_URL}?{query_string}")

if __name__ == '__main__':
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8080, reload=True)