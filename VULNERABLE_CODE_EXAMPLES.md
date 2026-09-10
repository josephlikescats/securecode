# Vulnerable Code Examples for Testing

These are intentionally vulnerable code snippets you can paste into the SecureCode AI dashboard at `http://127.0.0.1:3000/scan` to test vulnerability detection, fingerprinting, remediation suggestions, and security test generation.

## 1. SQL Injection (Python)

```python
def get_user(user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return db.execute(query)
```

**Expected findings**: SQL Injection, CWE-89, High severity
**Fingerprint**: Contains malicious inputs like `' OR '1'='1`, benign inputs like `42`

---

## 2. Command Injection (Python)

```python
import os

def run_backup(filename):
    user_input = input("Enter backup name: ")
    os.system(f"tar -czf {user_input}.tar.gz {filename}")
```

**Expected findings**: Command Injection, CWE-78, Critical severity
**Fingerprint**: Contains malicious inputs like `; id`, `$(whoami)`, benign inputs like `backup_01`
**Patch example** (rejects shell interpretation):
```python
import subprocess

def run_backup(filename):
    user_input = input("Enter backup name: ")
    # shell=False prevents metacharacter interpretation; arguments passed as list
    subprocess.run(["tar", "-czf", f"{user_input}.tar.gz", filename], shell=False, check=True)
```

With this patch, shell metacharacters like `; id` or `$(whoami)` are treated as literal filename characters and cannot execute arbitrary commands.

---

## 3. Cross-Site Scripting / XSS (JavaScript)

```javascript
function displayUserComment(comment) {
  const div = document.getElementById('comments');
  div.innerHTML = '<p>' + comment + '</p>';
}
```

**Expected findings**: XSS Vulnerability, CWE-79, High severity
**Fingerprint**: Malicious inputs like `<script>alert(1)</script>`, benign inputs like `Hello, World`

---

## 4. Hardcoded Secret (Python)

```python
API_KEY = "sk-1234567890abcdefghijklmnop"
DATABASE_PASSWORD = "admin_password_2024"

def connect_to_api():
    headers = {"Authorization": f"Bearer {API_KEY}"}
    return requests.get("https://api.example.com/data", headers=headers)
```

**Expected findings**: Hardcoded Secret, CWE-798, High severity
**Fingerprint**: Suggests storing secrets in environment variables or secret management systems

---

## 5. Path Traversal (Python)

```python
def serve_file(filename):
    filepath = f"/var/www/uploads/{filename}"
    with open(filepath, 'r') as f:
        return f.read()
```

**Expected findings**: Path Traversal, CWE-22, High severity
**Fingerprint**: Malicious inputs like `../../etc/passwd`, benign inputs like `profile.pdf`

---

## 6. Insecure Deserialization (Python)

```python
import pickle

def load_user_data(data_bytes):
    user_data = pickle.loads(data_bytes)
    return user_data
```

**Expected findings**: Insecure Deserialization, CWE-502, High severity
**Fingerprint**: Warns about arbitrary code execution risk

---

## 7. Weak Cryptography (Python)

```python
import hashlib

def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()

def encrypt_token(token):
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(token)
```

**Expected findings**: Weak Crypto, CWE-327, Medium severity
**Fingerprint**: Recommends SHA-256, bcrypt, or Argon2 for passwords

---

## 8. Insecure Random (Python)

```python
import random

def generate_session_token():
    token = ''.join([str(random.randint(0, 9)) for _ in range(32)])
    return token

def generate_csrf_token():
    return str(random.random())
```

**Expected findings**: Insecure Random, CWE-338, High severity
**Fingerprint**: Suggests using `secrets` or `os.urandom()` for security-sensitive values

---

## 9. Multiple Vulnerabilities (Python)

```python
import os
import pickle

def process_request(request):
    # SQL Injection
    user_id = request.get('user_id')
    query = f"SELECT * FROM users WHERE id = {user_id}"
    
    # Insecure Deserialization
    session_data = pickle.loads(request.get('session'))
    
    # Command Injection
    output_file = request.get('filename')
    os.system(f"log_event > {output_file}")
    
    return db.execute(query)
```

**Expected findings**: Multiple vulnerabilities detected simultaneously
**Fingerprints**: One per finding with independent malicious/benign inputs

---

## 10. File Upload Vulnerability (Python)

```python
def upload_profile_picture(file):
    filename = file.filename
    filepath = f"./uploads/{filename}"
    file.save(filepath)
    return f"File saved to {filepath}"
```

**Expected findings**: Path Traversal via filename, no validation
**Patch example**: 
```python
import os
from werkzeug.utils import secure_filename

def upload_profile_picture(file):
    filename = secure_filename(file.filename)
    if not filename:
        return "Invalid filename"
    filepath = os.path.join("./uploads", filename)
    file.save(filepath)
    return f"File saved to {filepath}"
```

---

## Testing the Patch-Aware Fingerprint Feature

For example 2 (Command Injection), test the patch feature:

1. Scan the vulnerable code
2. Copy the finding from the results
3. Go to `POST /api/v1/attack-fingerprints` in the API docs
4. Provide the finding plus the patched code:

**Original code**:
```python
os.system(f"tar -czf {user_input}.tar.gz {filename}")
```

**Patched code**:
```python
subprocess.run(["tar", "-czf", f"{user_input}.tar.gz", filename], shell=False)
```

The fingerprint will now include a patch signature and updated expected behavior, letting you verify the fix works.

---

## Tips for Testing

- Paste one example at a time into the **Scan Code** tab
- Review the **Remediation** tab for fix suggestions
- Check the **Tests** tab for generated security test code
- Examine the fingerprint for malicious/benign inputs and expected behavior
- Use the patch feature to test fixes before committing

All examples are intentionally vulnerable for educational and testing purposes only.
