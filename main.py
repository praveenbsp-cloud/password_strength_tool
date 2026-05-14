import re
import math
import sqlite3
import hashlib
import random
import string

conn = sqlite3.connect("password_db.db")
cursor = conn.cursor()

cursor.execute('''
CREATE TABLE IF NOT EXISTS used_passwords (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    password_hash TEXT UNIQUE
)
''')

conn.commit()

def load_common_passwords():
    try:
        with open("common_passwords.txt", "r") as file:
            return set(line.strip() for line in file)
    except FileNotFoundError:
        return set()


COMMON_PASSWORDS = load_common_passwords()

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def is_password_reused(password):
    hashed = hash_password(password)

    cursor.execute(
        "SELECT * FROM used_passwords WHERE password_hash=?",
        (hashed,)
    )

    return cursor.fetchone() is not None

def save_password(password):
    hashed = hash_password(password)

    try:
        cursor.execute(
            "INSERT INTO used_passwords (password_hash) VALUES (?)",
            (hashed,)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        pass

def calculate_entropy(password):
    charset_size = 0

    if re.search(r"[a-z]", password):
        charset_size += 26

    if re.search(r"[A-Z]", password):
        charset_size += 26

    if re.search(r"[0-9]", password):
        charset_size += 10

    if re.search(r"[^A-Za-z0-9]", password):
        charset_size += 32

    if charset_size == 0:
        return 0

    entropy = len(password) * math.log2(charset_size)
    return round(entropy, 2)

def evaluate_password(password):
    score = 0
    feedback = []

    # Length Check
    if len(password) >= 12:
        score += 3
    elif len(password) >= 8:
        score += 2
    else:
        feedback.append("Increase password length to at least 12 characters.")

    # Lowercase
    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Add lowercase letters.")
    # Uppercase
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Add uppercase letters.")

    # Digits
    if re.search(r"[0-9]", password):
        score += 1
    else:
        feedback.append("Add numbers.")

    # Special Characters
    if re.search(r"[^A-Za-z0-9]", password):
        score += 2
    else:
        feedback.append("Add special characters.")

    # Common Password Check
    if password.lower() in COMMON_PASSWORDS:
        feedback.append("This is a very common password.")
        score -= 3

    # Reuse Check
    if is_password_reused(password):
        feedback.append("This password was already used before.")
        score -= 2

    # Entropy
    entropy = calculate_entropy(password)

    if entropy > 80:
        strength = "Very Strong"
    elif entropy > 60:
        strength = "Strong"
    elif entropy > 40:
        strength = "Moderate"
    else:
        strength = "Weak"

    return {
        "score": score,
        "entropy": entropy,
        "strength": strength,
        "feedback": feedback
    }

def generate_strong_password(length=16):
    characters = (
        string.ascii_letters +
        string.digits +
        string.punctuation
    )

    password = ''.join(random.choice(characters) for _ in range(length))

    return password

def main():
    print("=" * 50)
    print("PASSWORD STRENGTH EVALUATION TOOL")
    print("=" * 50)

    password = input("Enter a password: ")

    result = evaluate_password(password)

    print("\n--- PASSWORD ANALYSIS ---")
    print(f"Strength  : {result['strength']}")
    print(f"Entropy   : {result['entropy']} bits")
    print(f"Score     : {result['score']}")

    if result['feedback']:
        print("\nSuggestions:")
        for item in result['feedback']:
            print(f"- {item}")

    if result['strength'] in ["Weak", "Moderate"]:
        print("\nSuggested Strong Password:")
        print(generate_strong_password())

        if result['strength'] in ["Strong", "Very Strong"]:
            save_password(password)


if __name__ == "__main__":
    main()