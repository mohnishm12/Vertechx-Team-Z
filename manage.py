"""Accounts for a real deployment (uses the same DATABASE_URL / GP_DB as the server).
    python manage.py adduser trustee1        (asks for the password; the user must change it at first login)
    python manage.py users
    python manage.py samplebank > bank.csv   (a synthetic 3,000-question bank for trial runs)
    python manage.py demo on / demo off      (test accounts with one shared password, shown as demo sign-ins)
Account names: admin, registrar, investigator, trustee1..trustee5, centre-0..centre-499."""
import getpass, os, sys
import auth, db

if __name__ == "__main__":
    db.init()
    if len(sys.argv) == 3 and sys.argv[1] == "adduser":
        pw = getpass.getpass(f"password for {sys.argv[2]} (10+ chars): ")
        auth.add_user(sys.argv[2].lower(), pw, must_change=True); print("ok")
    elif len(sys.argv) == 3 and sys.argv[1] == "clearmfa":  # lost phone, incl. the admin's own
        auth.mfa_clear(sys.argv[2].lower()); print("two-step sign-in cleared; the account is signed out everywhere")
    elif sys.argv[1:2] == ["demo"] and sys.argv[2:3] in (["on"], ["off"]):  # test accounts with one shared, published password

        names = ["controller", "registrar", "investigator"] + [f"trustee{i}" for i in range(1, 6)] + ["centre-0", "centre-3"]
        if sys.argv[2] == "off":
            with db.tx() as t:
                for n in names: t.run("DELETE FROM users WHERE username=?", n); t.run("DELETE FROM mfa WHERE username=?", n)
                t.run("DELETE FROM meta WHERE k='demo_logins' OR k LIKE 'demo_share%'")
            print("demo accounts deleted, demo sign-ins off")
        else:
            pw = os.getenv("GP_DEMO_PASSWORD") or getpass.getpass("shared demo password (10+ chars): ")
            for n in names: auth.add_user(n, pw)
            db.put("demo_logins", {"password": pw, "accounts": names}); print("ok:", ", ".join(names))
    elif sys.argv[1:] == ["samplebank"]:
        import csv, secrets
        from ghost import make_bank
        w = csv.writer(sys.stdout, lineterminator="\n"); w.writerow(["topic", "setter", "difficulty", "text"])
        for q in make_bank(secrets.randbits(128)): w.writerow([f"T{q['topic']}", f"S{q['setter']}", q["diff"], q["text"]])
    elif sys.argv[1:] == ["users"]:
        for row in db.read("SELECT username, role, centre, last_login FROM users ORDER BY role, username"): print(*row)
    else: sys.exit(__doc__)
