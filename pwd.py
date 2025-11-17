import secrets
import string

# Avoid ambiguous characters like l, 1, I, o, O, 0
AMBIGUOUS = "l1IoO0"

def calculate_entropy(password_length, char_pool_size):
    import math
    return round(password_length * math.log2(char_pool_size), 2)

def strength_label(entropy):
    if entropy < 40:
        return "Weak"
    elif entropy < 60:
        return "Medium"
    elif entropy < 80:
        return "Strong"
    else:
        return "Very Strong"

def generate_password(
    length=12, 
    use_upper=True, 
    use_lower=True, 
    use_numbers=True, 
    use_symbols=True,
    exclude_ambiguous=True
):
    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    numbers = string.digits
    symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?/"  # safer set than string.punctuation
    
    char_pool = ""

    if use_upper:
        char_pool += upper
    if use_lower:
        char_pool += lower
    if use_numbers:
        char_pool += numbers
    if use_symbols:
        char_pool += symbols

    if exclude_ambiguous:
        char_pool = ''.join(c for c in char_pool if c not in AMBIGUOUS)

    if not char_pool:
        return None, "Error: No character types selected."

    # Ensure password contains at least one of each selected type
    password = []
    if use_upper:
        password.append(secrets.choice(upper))
    if use_lower:
        password.append(secrets.choice(lower))
    if use_numbers:
        password.append(secrets.choice(numbers))
    if use_symbols:
        password.append(secrets.choice(symbols))

    while len(password) < length:
        password.append(secrets.choice(char_pool))

    secrets.SystemRandom().shuffle(password)
    final_password = ''.join(password)

    entropy = calculate_entropy(length, len(char_pool))
    label = strength_label(entropy)

    return final_password, (entropy, label)

def main():
    print("🔥 ADVANCED PASSWORD GENERATOR 🔥")

    try:
        length = int(input("Password length (e.g. 16): "))
    except ValueError:
        print("Invalid input. Using default length 16.")
        length = 16

    use_upper = input("Include uppercase? (y/n): ").lower() == "y"
    use_lower = input("Include lowercase? (y/n): ").lower() == "y"
    use_numbers = input("Include numbers? (y/n): ").lower() == "y"
    use_symbols = input("Include symbols? (y/n): ").lower() == "y"
    exclude_ambiguous = input("Exclude confusing characters (l, 1, I, O, 0)? (y/n): ").lower() == "y"

    try:
        count = int(input("How many passwords to generate? (1–20): "))
    except ValueError:
        count = 1

    print("\nGenerating passwords...\n")

    for i in range(count):
        password, info = generate_password(
            length, use_upper, use_lower, use_numbers, use_symbols, exclude_ambiguous
        )
        entropy, strength = info

        print(f"Password {i+1}: {password}")
        print(f"Entropy: {entropy} bits → Strength: {strength}\n")

    save_choice = input("Save passwords to a file? (y/n): ").lower()
    if save_choice == "y":
        label = input("Enter a label for these passwords (e.g. Banking): ")
        with open("passwords.txt", "a") as f:
            f.write(f"\n[{label}]\n")
            for i in range(count):
                pw, _ = generate_password(
                    length, use_upper, use_lower, use_numbers, use_symbols, exclude_ambiguous
                )
                f.write(pw + "\n")
        print("Saved to passwords.txt successfully!")

if __name__ == "__main__":
    main()
