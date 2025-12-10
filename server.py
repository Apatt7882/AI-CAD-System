from flask import Flask, request, jsonify, make_response, send_from_directory
import jwt
import datetime
import os

app = Flask(__name__, static_folder='.')

# --- Configuration ---
# In a real app, use complex random strings for these secrets
ACCESS_TOKEN_SECRET = os.environ.get('ACCESS_TOKEN_SECRET', 'your-secure-access-secret-key')
REFRESH_TOKEN_SECRET = os.environ.get('REFRESH_TOKEN_SECRET', 'your-secure-refresh-secret-key')

# --- Mock Database ---
# NOTE: This is separate from the 'mockUsers' in your admin.html localStorage.
# For the login to work, the server needs its own list of users.
USERS_DB = [
    {
        "unitId": "1A12",
        "password": "password",  # In production, verify hashed passwords!
        "firstName": "John",
        "lastName": "Doe",
        "rank": "Officer",
        "department": "Police",
        "permission": "User"
    }
]

# Store valid refresh tokens (In production, use a database or Redis)
valid_refresh_tokens = []

# --- Helper Functions ---
def generate_tokens(user):
    # Access Token (Short-lived, e.g., 15 minutes)
    access_payload = {
        'unitId': user['unitId'],
        'exp': datetime.datetime.utcnow() + datetime.timedelta(minutes=15)
    }
    access_token = jwt.encode(access_payload, ACCESS_TOKEN_SECRET, algorithm="HS256")

    # Refresh Token (Long-lived, e.g., 7 days)
    refresh_payload = {
        'unitId': user['unitId'],
        'exp': datetime.datetime.utcnow() + datetime.timedelta(days=7)
    }
    refresh_token = jwt.encode(refresh_payload, REFRESH_TOKEN_SECRET, algorithm="HS256")
    
    return access_token, refresh_token

# --- Routes ---

@app.route('/')
def index():
    return send_from_directory('.', 'index.html')

@app.route('/<path:filename>')
def serve_static(filename):
    # Serves html, css, js files from the current directory
    return send_from_directory('.', filename)

@app.route('/auth', methods=['POST'])
def login():
    data = request.get_json()
    unit_id = data.get('unitId')
    password = data.get('password')

    # Check credentials against USERS_DB
    user = next((u for u in USERS_DB if u['unitId'] == unit_id and u['password'] == password), None)

    if not user:
        return jsonify({'message': 'Invalid credentials'}), 401

    access_token, refresh_token = generate_tokens(user)
    valid_refresh_tokens.append(refresh_token)

    resp = make_response(jsonify({'message': 'Login successful'}))
    
    # Set HttpOnly Cookies
    resp.set_cookie('accessToken', access_token, httponly=True, samesite='Strict')
    resp.set_cookie('refreshToken', refresh_token, httponly=True, path='/refresh', samesite='Strict')
    
    print(f"User {unit_id} logged in.")
    return resp

@app.route('/refresh', methods=['GET', 'POST'])
def refresh():
    refresh_token = request.cookies.get('refreshToken')
    
    if not refresh_token or refresh_token not in valid_refresh_tokens:
        return jsonify({'message': 'Not authenticated'}), 401
        
    try:
        payload = jwt.decode(refresh_token, REFRESH_TOKEN_SECRET, algorithms=["HS256"])
        user = next((u for u in USERS_DB if u['unitId'] == payload['unitId']), None)
        
        if not user:
            return jsonify({'message': 'User not found'}), 401

        # Generate new access token
        access_payload = {
            'unitId': user['unitId'],
            'exp': datetime.datetime.utcnow() + datetime.timedelta(minutes=15)
        }
        new_access_token = jwt.encode(access_payload, ACCESS_TOKEN_SECRET, algorithm="HS256")

        resp = make_response(jsonify({'message': 'Token refreshed', 'user': user}))
        resp.set_cookie('accessToken', new_access_token, httponly=True, samesite='Strict')
        return resp
        
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return jsonify({'message': 'Invalid token'}), 401

@app.route('/logout', methods=['POST', 'GET'])
def logout():
    resp = make_response(jsonify({'message': 'Logged out'}))
    resp.delete_cookie('accessToken')
    resp.delete_cookie('refreshToken', path='/refresh')
    return resp

if __name__ == '__main__':
    print("Server running on http://localhost:5000")
    app.run(debug=True, port=5000)