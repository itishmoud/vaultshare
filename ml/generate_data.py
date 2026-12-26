import csv
import random
import string
from pathlib import Path

SEED = 42
SAMPLES_PER_CLASS = 300
OUTPUT_PATH = Path(__file__).resolve().parent / "dataset.csv"

ALPHANUM = string.ascii_letters + string.digits
HEX_CHARS = "0123456789abcdef"
UPPER_ALPHANUM = string.ascii_uppercase + string.digits
B64URL_CHARS = string.ascii_letters + string.digits + "-_"


def rand_str(rng: random.Random, charset: str, length: int) -> str:
    return "".join(rng.choices(charset, k=length))


def make_high_sensitivity(rng: random.Random) -> str:
    kind = rng.choice(
        [
            "api_key",
            "jwt",
            "private_key",
            "db_url",
            "aws_key",
            "env_secret",
            "bearer_token",
        ]
    )

    if kind == "api_key":
        prefix = rng.choice(["vsk_live_", "vsk_test_", "api_live_", "pat_prod_", "svc_key_", "tok_live_"])
        token = prefix + rand_str(rng, ALPHANUM, rng.randint(24, 36))
        return rng.choice(
            [
                token,
                f"api_key={token}",
                f"API Key: {token}",
                f"Use this service key for prod: {token}",
                f"SERVICE_API_KEY={token}",
            ]
        )

    if kind == "jwt":
        header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        payload = "eyJ" + rand_str(rng, B64URL_CHARS, rng.randint(28, 48))
        sig = rand_str(rng, B64URL_CHARS, rng.randint(32, 43))
        jwt_val = f"{header}.{payload}.{sig}"
        return rng.choice(
            [
                jwt_val,
                f"Authorization: Bearer {jwt_val}",
                f"jwt_token={jwt_val}",
                f"access_token: {jwt_val}",
            ]
        )

    if kind == "private_key":
        key_type = rng.choice(["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY"])
        chunk_a = rand_str(rng, ALPHANUM, 16)
        chunk_b = rand_str(rng, ALPHANUM, 16)
        return f"-----BEGIN {key_type}-----\nSYNTHETIC_KEY_{chunk_a}\nSYNTHETIC_KEY_{chunk_b}\n-----END {key_type}-----"

    if kind == "db_url":
        scheme = rng.choice(["postgresql", "postgresql+psycopg", "postgres", "mysql", "mongodb+srv", "redis"])
        user = rng.choice(["appuser", "admin", "vault_svc", "dbowner", "analytics"])
        password = rand_str(rng, ALPHANUM, rng.randint(14, 24))
        host = rng.choice(["db.prod.example.net", "pg-01.internal.example", "cluster0.example.net", "rds-main.example.org"])
        port = rng.choice(["5432", "3306", "6379", "27017"])
        dbname = rng.choice(["vaultshare", "production", "payments", "core_db"])
        if scheme == "redis":
            url = f"redis://:{password}@{host}:{port}/0"
        elif scheme == "mongodb+srv":
            url = f"mongodb+srv://{user}:{password}@{host}/{dbname}?retryWrites=true"
        else:
            url = f"{scheme}://{user}:{password}@{host}:{port}/{dbname}?sslmode=require"
        return rng.choice([url, f"DATABASE_URL={url}", f"DB connection string: {url}"])

    if kind == "aws_key":
        access_key = rng.choice(["AKIX", "ASIX"]) + rand_str(rng, UPPER_ALPHANUM, 16)
        secret_key = rand_str(rng, ALPHANUM, 40)
        return rng.choice(
            [
                f"AWS_ACCESS_KEY_ID={access_key}\nAWS_SECRET_ACCESS_KEY={secret_key}",
                f"aws_access_key_id = {access_key} aws_secret_access_key = {secret_key}",
                f"IAM key {access_key} secret {secret_key}",
            ]
        )

    if kind == "env_secret":
        var_a = rng.choice(["SECRET_KEY", "MASTER_KEY", "JWT_SECRET", "SIGNING_SECRET", "ENCRYPTION_KEY"])
        var_b = rng.choice(["BILLING_API_KEY", "MAILER_API_KEY", "REPO_TOKEN", "HOOK_SECRET"])
        val_a = rand_str(rng, HEX_CHARS, 32)
        val_b = rng.choice(["vsk_live_", "mail_key_", "hook_sec_", "pat_prod_"]) + rand_str(rng, ALPHANUM, 28)
        return f"{var_a}={val_a}\n{var_b}={val_b}"

    bearer = rand_str(rng, B64URL_CHARS, rng.randint(36, 52))
    return rng.choice(
        [
            f"Authorization: Bearer {bearer}",
            f"X-API-Key: {bearer}",
            f"client_secret={bearer}",
        ]
    )


def make_medium_sensitivity(rng: random.Random) -> str:
    kind = rng.choice(
        [
            "password",
            "pin",
            "recovery_code",
            "internal_host",
            "personal_contact",
        ]
    )

    if kind == "password":
        words = ["Maple", "Cedar", "River", "Quartz", "Cobalt", "Summit", "Harbor", "Falcon", "Amber", "Linden"]
        pwd = f"{rng.choice(words)}{rng.choice(['!', '@', '#', '$'])}{rng.randint(100, 9999)}{rng.choice(words).lower()}"
        return rng.choice(
            [
                f"Guest WiFi password: {pwd}",
                f"Staging portal password is {pwd}",
                f"Temp login password: {pwd}",
                f"Router admin passphrase: {pwd}",
                f"Shared test account creds: user=qa_tester password={pwd}",
            ]
        )

    if kind == "pin":
        pin_len = rng.choice([4, 6])
        pin = "".join(rng.choices(string.digits, k=pin_len))
        return rng.choice(
            [
                f"Office door PIN: {pin}",
                f"Alarm keypad code is {pin}",
                f"Voicemail PIN: {pin}",
                f"Locker passcode: {pin}",
                f"Conference room access pin {pin}",
            ]
        )

    if kind == "recovery_code":
        codes = [
            f"{rng.randint(1000, 9999)}-{rng.randint(1000, 9999)}"
            for _ in range(rng.randint(2, 4))
        ]
        joined = ", ".join(codes)
        return rng.choice(
            [
                f"MFA recovery codes: {joined}",
                f"Backup verification codes: {joined}",
                f"2FA emergency recovery code: {codes[0]}",
                f"Account restore codes: {' '.join(codes)}",
            ]
        )

    if kind == "internal_host":
        subnet = rng.choice(["192.0.2", "198.51.100", "203.0.113"])
        ip = f"{subnet}.{rng.randint(1, 254)}"
        host = rng.choice(
            [
                "bastion-01.corp.internal",
                "staging-db.vpc.local",
                "jenkins-ci.intranet.example",
                "vpn-gw.office.internal",
                "metrics-node.corp.local",
            ]
        )
        port = rng.choice([22, 8080, 8443, 9090, 5432])
        return rng.choice(
            [
                f"Internal jump host: {host} ({ip}:{port})",
                f"Connect to staging server at {ip} on port {port}",
                f"Private endpoint: https://{host}:{port}/admin",
                f"SSH bastion IP {ip} hostname {host}",
            ]
        )

    first = rng.choice(["alex", "jordan", "taylor", "morgan", "casey", "sam", "riley", "jamie"])
    last = rng.choice(["smith", "patel", "kim", "garcia", "nguyen", "brown", "lee", "chen"])
    domain = rng.choice(["example.com", "example.org", "example.net"])
    email = f"{first}.{last}{rng.randint(1, 99)}@{domain}"
    phone = f"+1-555-01{rng.randint(0, 99):02d}"
    return rng.choice(
        [
            f"Personal contact: {email}, phone {phone}",
            f"Reach me on my mobile {phone} or {email}",
            f"Emergency contact email {email} and cell {phone}",
            f"Candidate phone number: {phone} ({email})",
        ]
    )


def make_low_sensitivity(rng: random.Random) -> str:
    kind = rng.choice(
        [
            "meeting",
            "shopping",
            "plain_note",
            "benign_code",
        ]
    )

    if kind == "meeting":
        day = rng.choice(["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "tomorrow"])
        hour = rng.choice(["9:00 AM", "10:30 AM", "1:00 PM", "2:30 PM", "4:00 PM"])
        topic = rng.choice(
            [
                "sprint planning",
                "design review",
                "roadmap sync",
                "quarterly retrospective",
                "onboarding kickoff",
                "architecture walkthrough",
            ]
        )
        room = rng.choice(["Room B", "Main Conference Room", "Zoom", "Floor 3 Lounge"])
        return rng.choice(
            [
                f"Reminder: {topic} on {day} at {hour} in {room}.",
                f"Please bring your notes to the {topic} meeting {day} at {hour}.",
                f"Team {topic} moved to {day} at {hour}.",
            ]
        )

    if kind == "shopping":
        items = rng.sample(
            [
                "milk",
                "eggs",
                "sourdough bread",
                "coffee beans",
                "olive oil",
                "apples",
                "spinach",
                "pasta",
                "oatmeal",
                "tomatoes",
                "yogurt",
                "paper towels",
            ],
            k=rng.randint(3, 6),
        )
        return rng.choice(
            [
                f"Shopping list: {', '.join(items)}.",
                f"Grocery run tonight: buy {', '.join(items)}.",
                f"Pick up {', '.join(items)} on the way home.",
            ]
        )

    if kind == "plain_note":
        return rng.choice(
            [
                "Remember to water the plants before leaving for the weekend.",
                "Book recommendation: Designing Data-Intensive Applications.",
                "Flight lands around 6pm, grab a taxi from terminal 2.",
                "Check the weather forecast before Saturday morning hike.",
                "Draft blog post outline: introduction, benchmarks, takeaways.",
                "Lunch spots nearby: Thai kitchen, noodle bar, or sandwich shop.",
                "Return library books before the end of the month.",
                "Update the README with local setup instructions after release.",
                "Happy birthday! Hope you have a wonderful celebration tonight.",
                "Call the dentist on Tuesday afternoon to reschedule the checkup.",
            ]
        )

    return rng.choice(
        [
            "def add_numbers(a: int, b: int) -> int:\n    return a + b",
            "for index in range(10):\n    print(index * 2)",
            "const greeting = 'Hello, world!';\nconsole.log(greeting);",
            "SELECT category, COUNT(*) FROM products GROUP BY category;",
            "function formatDate(d) { return d.toISOString().slice(0, 10); }",
            "git checkout -b feature/cleanup && pytest -q",
            "items = [x for x in values if x > 0]",
            "border-radius: 8px; padding: 12px 16px; display: flex;",
        ]
    )


def generate_dataset(output_path: Path = OUTPUT_PATH, seed: int = SEED) -> list[tuple[str, str]]:
    rng = random.Random(seed)
    rows: list[tuple[str, str]] = []
    for _ in range(SAMPLES_PER_CLASS):
        rows.append((make_high_sensitivity(rng), "high_sensitivity"))
        rows.append((make_medium_sensitivity(rng), "medium_sensitivity"))
        rows.append((make_low_sensitivity(rng), "low_sensitivity"))
    rng.shuffle(rows)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["text", "label"])
        writer.writerows(rows)

    return rows


if __name__ == "__main__":
    generated = generate_dataset()
    print(f"Generated {len(generated)} rows at {OUTPUT_PATH}")
