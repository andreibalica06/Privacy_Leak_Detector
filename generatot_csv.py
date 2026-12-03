import random
import pandas as pd
from faker import Faker

fake = Faker("ro_RO")
Faker.seed(42)
random.seed(42)

def generate_id_series():
    return fake.bothify("??######").upper()

def generate_note():
    return random.choice([
        "Clientul cere rambursare.",
        "Livrare intarziata, reclamatie.",
        f"Suna-l la {fake.phone_number()} dupa ora 17.",
        f"Trimite factura la {fake.email()}.",
        f"Plata cu cardul {fake.credit_card_number()} a esuat.",
        f"Clientul {fake.name()} a cerut schimbarea adresei.",
    ])

rows = []

for i in range(1, 5001):
    email, phone = fake.email(), fake.phone_number()
    contact_is_email = random.random() < 0.5
    row = {
        "id_client": i,
        "nume": fake.name(),
        "email": email,
        "telefon": phone,
        "cnp": fake.ssn(),
        "serie_ci": generate_id_series(),
        "iban": fake.iban(),
        "card": fake.credit_card_number(),
        "ip_login": fake.ipv4(),
        "oras": fake.city(),
        "data_nasterii": fake.date_of_birth(minimum_age=18, maximum_age=80),
        "suma_comanda": round(random.uniform(10, 2000), 2),
        "contact": email if contact_is_email else phone,
        "col_17": fake.email(),
        "note_suport": generate_note(),
    }
    rows.append(row)

df = pd.DataFrame(rows)

dirty_columns = [
    "email", "telefon", "cnp", "serie_ci", "iban",
    "card", "ip_login", "oras", "data_nasterii",
    "contact", "col_17", "note_suport"
]
dirty_values = [None, "null", "-", "n/a"]

for col in dirty_columns:
    dirty_ratio = random.uniform(0.02, 0.06)
    sample_idx = df.sample(frac=dirty_ratio, random_state=random.randint(1, 10000)).index
    df.loc[sample_idx, col] = [random.choice(dirty_values) for _ in sample_idx]

df.to_csv("synthetic_customers.csv", index=False)