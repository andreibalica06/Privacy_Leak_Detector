import os
import random
import pandas as pd
from faker import Faker

fake = Faker("ro_RO")
Faker.seed(42)
random.seed(42)


def generate_id_series():
    return fake.bothify("??######").upper()


def generate_support_note():
    birth_date = fake.date_of_birth(minimum_age=18, maximum_age=80)
    return random.choice([
        "Clientul cere rambursare.",
        "Livrare intarziata, reclamatie.",
        f"Suna-l la {fake.phone_number()} dupa ora 17.",
        f"Trimite factura la {fake.email()}.",
        f"Plata cu cardul {fake.credit_card_number()} a esuat.",
        f"Clientul {fake.name()} a cerut schimbarea adresei.",
        f"Comanda a fost livrata pe data {fake.date_this_year()}.",
        f"Clientul a confirmat data nasterii: {birth_date}.",
    ])


customer_rows = []

for client_id in range(1, 5001):
    email = fake.email()
    phone = fake.phone_number()
    has_email_in_unnamed_col = random.random() < 0.5

    row = {
        "id_client": client_id,
        "nume": fake.name(),
        "email": email,
        "telefon": phone,
        "cnp": fake.ssn(),
        "serie_ci": generate_id_series(),
        "iban": fake.iban(),
        "card": fake.credit_card_number(),
        "ip_login": fake.ipv4(),
        "oras": fake.name(),
        "data_nasterii": fake.date_of_birth(minimum_age=18, maximum_age=80),
        "suma_comanda": round(random.uniform(10, 2000), 2),
        "": email if has_email_in_unnamed_col else phone,
        "note_suport": generate_support_note(),
    }
    customer_rows.append(row)

df = pd.DataFrame(customer_rows)

columns_with_missing_data = [
    "email", "telefon", "cnp", "serie_ci", "iban",
    "card", "ip_login", "oras", "data_nasterii",
    "", "note_suport"
]
missing_placeholders = [None, "null", "-", "n/a"]

for col in columns_with_missing_data:
    missing_ratio = random.uniform(0.02, 0.06)
    sample_idx = df.sample(frac=missing_ratio, random_state=random.randint(1, 10000)).index
    df.loc[sample_idx, col] = [random.choice(missing_placeholders) for _ in sample_idx]

os.makedirs("datasets", exist_ok=True)
df.to_csv("datasets/synthetic_customers.csv", index=False)