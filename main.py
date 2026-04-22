import jwt
import time
import hashlib

class TokenAuth:
    def __init__(self, secret_key, algorithm='HS256'):
        self.secret_key = secret_key
        self.algorithm = algorithm

    def generate_token(self, user_id, username):
        payload = {
            'user_id': user_id,
            'username': username,
            'exp': int(time.time()) + 3600
        }
        token = jwt.encode(payload, self.secret_key, algorithm=self.algorithm)
        return token

    def verify_token(self, token):
        try:
            payload = jwt.decode(token, self.secret_key, algorithms=[self.algorithm])
            return payload
        except jwt.ExpiredSignatureError:
            return 'Token has expired'
        except jwt.InvalidTokenError:
            return 'Invalid token'

class User:
    def __init__(self, user_id, username, password):
        self.user_id = user_id
        self.username = username
        self.password = self.hash_password(password)

    def hash_password(self, password):
        return hashlib.sha256(password.encode()).hexdigest()

    def verify_password(self, password):
        return self.password == self.hash_password(password)

token_auth = TokenAuth('secret_key')

def register_user(user_id, username, password):
    user = User(user_id, username, password)
    return user

def login_user(user_id, username, password):
    user = register_user(user_id, username, password)
    if user.verify_password(password):
        token = token_auth.generate_token(user_id, username)
        return token
    else:
        return 'Incorrect password'

def protected_route(token):
    payload = token_auth.verify_token(token)
    if isinstance(payload, dict):
        return 'Welcome, ' + payload['username']
    else:
        return payload

user_id = '1'
username = 'john'
password = 'hello'

token = login_user(user_id, username, password)
print(protected_route(token))

token = login_user(user_id, username, 'wrong_password')
print(protected_route(token))

token = login_user(user_id, username, password)
print(protected_route(token))

token_auth = TokenAuth('wrong_secret_key')
print(token_auth.verify_token(token))

token_auth = TokenAuth('secret_key')
print(token_auth.verify_token(token))

token = token_auth.generate_token(user_id, username)
print(token)
print(token_auth.verify_token(token))