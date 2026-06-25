import urllib.request
import urllib.error


COMMON_PASSWORDS_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10k-most-common.txt"

def load_breached_passwords():
    """Fetches the 10k most common passwords list from SecLists over the internet."""
    print("[*] Downloading live database of common breached passwords...")
    try:
        
        with urllib.request.urlopen(COMMON_PASSWORDS_URL, timeout=5) as response:
            
            data = response.read().decode('utf-8')
            password_set = set(data.splitlines())
            print(f"[+] Successfully loaded {len(password_set)} breached passwords into memory.")
            return password_set
    except urllib.error.URLError:
        print("[-] Warning: Could not connect to the internet. Falling back to basic check.")
        return set()

def analyze_password(password, breach_list):
    """Analyzes the password against the breach database and predictable patterns."""
    clean_password = password.strip()
    
    if not clean_password:
        return " Error: Password cannot be blank."

    
    if clean_password.lower() in breach_list or clean_password in breach_list:
        return " CRITICAL RISK: This password was found in a database of commonly hacked passwords. Change it immediately!"

    
    if len(set(clean_password)) == 1:
        return " HIGH RISK: Your password is just the same character repeated."

    
    if len(clean_password) < 8:
        return " MEDIUM RISK: While not explicitly in the top breach list, it is too short (under 8 characters)."

    return " SAFE: This password is not on the common breach lists and meets basic complexity requirements."

def main():
    print("---  BreachCheck: Password Vulnerability Analyzer ---")
    
    
    breach_list = load_breached_passwords()
    print("-" * 55)
    
    while True:
        user_pass = input("\nEnter a password to analyze (or type 'exit' to quit): ")
        if user_pass.lower() == 'exit':
            print("Goodbye!")
            break
            
        result = analyze_password(user_pass, breach_list)
        print(result)

if __name__ == "__main__":
    main()
