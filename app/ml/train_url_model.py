"""Train the URL phishing detection model using RandomForestClassifier."""
import os
import sys
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import classification_report, accuracy_score
import joblib

# Add project root to path so we can import modules
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, BASE_DIR)
from app.utils.feature_extractor import extract_url_features, URL_FEATURE_NAMES

MODELS_DIR = os.path.join(BASE_DIR, "models")
DATA_DIR = os.path.join(BASE_DIR, "data")

# ──────────────────────────────────────────────
# Training data: phishing and safe URLs
# ──────────────────────────────────────────────

PHISHING_URLS = [
    # IP-based URLs
    "http://192.168.1.1/login.php",
    "http://203.0.113.50/secure/verify.html",
    "http://198.51.100.25/account/update",
    "http://172.16.0.1/banking/login",
    "http://10.0.0.1:8080/admin/password-reset",
    "http://185.234.72.12/paypal/signin",
    "http://91.234.56.78/verify-account/confirm",
    "http://45.67.89.12/bank-login/secure",
    "http://103.22.44.55/update-credentials",
    "http://78.90.12.34/webmail/login.php",
    "http://112.33.44.55/account/verify-identity",
    "http://200.100.50.25/signin/credentials",

    # Suspicious TLD URLs
    "http://verify-account.xyz/login",
    "http://secure-banking.tk/verify",
    "http://login-update.click/account",
    "http://account-verify.top/secure",
    "http://paypal-security.gq/signin",
    "http://apple-verify.cf/account",
    "http://microsoft-alert.buzz/update",
    "http://amazon-security.icu/verify",
    "http://netflix-confirm.work/login",
    "http://google-alert.fun/password",
    "http://bank-update.ml/secure/login",
    "http://email-verify.ga/confirm",
    "http://secure-login.xyz/bank/verify",
    "http://account-update.top/credentials",
    "http://verify-identity.click/signin",

    # Lookalike / misspelled domains
    "http://paypa1-security.com/login",
    "http://g00gle-verify.com/account",
    "http://arnazon-support.com/help",
    "http://app1e-security.com/verify",
    "http://micr0soft-alert.com/password",
    "http://faceb00k-security.com/login",
    "http://linkedln-verify.com/signin",
    "http://twltter-security.com/account",
    "http://dropb0x-share.com/document",
    "http://instaqram-verify.com/confirm",
    "http://yah00-security.com/update",
    "http://netfliix-renew.com/billing",
    "http://wellsfarg0-secure.com/login",
    "http://chasebank-verify.net/signin",
    "http://citlbank-online.com/account",

    # Many subdomains
    "http://login.secure.bank.verify.com/account",
    "http://signin.update.paypal.confirm.org/credentials",
    "http://account.verify.secure.login.net/password",
    "http://mail.secure.google.verify.com/signin",
    "http://banking.update.secure.login.org/account",
    "http://confirm.identity.account.verify.net/login",
    "http://secure.verify.update.password.com/bank",
    "http://login.confirm.secure.account.org/verify",

    # @ symbol URLs
    "http://google.com@malicious-site.com/login",
    "http://paypal.com@phishing-site.xyz/verify",
    "http://amazon.com@fake-alert.tk/account",
    "http://apple.com@verify-scam.com/signin",
    "http://microsoft.com@update-alert.click/password",
    "http://facebook.com@secure-login.gq/account",

    # Punycode URLs
    "http://xn--pple-43d.com/login",
    "http://xn--gogle-gra.com/verify",
    "http://xn--paypl-vua.com/signin",
    "http://xn--mcrosoft-d4a.com/update",
    "http://xn--amzon-cua.com/account",

    # Long URLs with suspicious patterns
    "http://verify-your-account-immediately-before-suspension.malicious-domain.xyz/login.php?id=12345&token=abc&redirect=true&session=xyz&user=victim",
    "http://secure-login-portal.fake-bank.top/account/verify/credentials/update.php?action=confirm&ref=9876543",
    "http://account-verification-required-urgent.phishing-site.click/login?user=target&verify=true&action=update",
    "http://password-reset-confirmation-required.scam.gq/reset.php?token=fake123&email=victim@mail.com",
    "http://update-your-payment-information-now.fake.tk/billing/update.php?card=required&action=verify",

    # HTTP (no HTTPS) with suspicious words
    "http://secure-bank-login.com/verify/account/password",
    "http://verify-your-paypal.com/signin/credentials",
    "http://login-secure-portal.com/bank/account/update",
    "http://confirm-identity-now.com/account/verify",
    "http://update-account-info.com/secure/login/password",
    "http://reset-password-portal.com/credentials/update",
    "http://secure-signin-verify.com/account/confirm",
    "http://bank-account-update.com/login/verify/secure",
    "http://verify-email-identity.com/confirm/signin",
    "http://confirm-payment-details.com/billing/update",

    # Mixed suspicious features
    "http://192.168.1.100/paypal-login/verify.php?user=admin",
    "http://login-verify.xyz:8080/account/update?redirect=bank",
    "http://secure.verify.update.bank-login.tk/signin.php",
    "http://xn--ppay-fla.com@192.168.1.1/verify/account",
    "http://account-suspended-verify-now.top/login.html?token=abc123",
]

SAFE_URLS = [
    # Major websites with HTTPS
    "https://www.google.com",
    "https://www.google.com/search?q=machine+learning",
    "https://mail.google.com/mail/inbox",
    "https://drive.google.com/drive/my-drive",
    "https://docs.google.com/document/d/abc123",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.facebook.com",
    "https://www.twitter.com",
    "https://www.linkedin.com/feed",
    "https://www.instagram.com/explore",
    "https://www.reddit.com/r/programming",
    "https://www.amazon.com/dp/B09V3KXJPB",
    "https://www.ebay.com/itm/12345",
    "https://www.apple.com/iphone",
    "https://www.microsoft.com/en-us/windows",

    # Banking and financial (legitimate)
    "https://www.chase.com/personal/banking",
    "https://www.bankofamerica.com/online-banking",
    "https://www.wellsfargo.com/checking",
    "https://www.paypal.com/myaccount",
    "https://www.citibank.com/login",
    "https://online.americanexpress.com/myca",
    "https://www.capitalone.com/bank",
    "https://www.discover.com/credit-cards",

    # News and media
    "https://www.bbc.com/news",
    "https://www.cnn.com/world",
    "https://www.nytimes.com/2024/technology",
    "https://www.reuters.com/business",
    "https://www.theguardian.com/science",
    "https://www.aljazeera.com",
    "https://www.alarabiya.net",

    # Education
    "https://www.coursera.org/learn/machine-learning",
    "https://www.edx.org/course/cs50",
    "https://www.khanacademy.org/math",
    "https://www.udemy.com/course/python-bootcamp",
    "https://scholar.google.com/citations",
    "https://www.mit.edu/admissions",
    "https://www.stanford.edu/academics",
    "https://www.harvard.edu/programs",

    # Technology
    "https://github.com/microsoft/vscode",
    "https://stackoverflow.com/questions/tagged/python",
    "https://www.python.org/downloads",
    "https://docs.python.org/3/library",
    "https://www.npmjs.com/package/react",
    "https://developer.mozilla.org/en-US",
    "https://www.w3schools.com/python",
    "https://code.visualstudio.com/docs",
    "https://www.docker.com/get-started",
    "https://kubernetes.io/docs",

    # Shopping (legitimate)
    "https://www.walmart.com/browse/electronics",
    "https://www.target.com/deals",
    "https://www.bestbuy.com/site/computers-tablets",
    "https://www.costco.com/grocery.html",
    "https://www.ikea.com/us/en/rooms/living-room",
    "https://www.nike.com/w/new-releases",
    "https://www.zara.com/us/en/woman",

    # Government
    "https://www.usa.gov",
    "https://www.irs.gov/refunds",
    "https://www.ssa.gov/myaccount",
    "https://www.state.gov/passports",
    "https://www.cdc.gov/covid-19",

    # Health
    "https://www.webmd.com/symptoms",
    "https://www.mayoclinic.org/diseases-conditions",
    "https://www.who.int/news-room",

    # Miscellaneous safe
    "https://www.wikipedia.org/wiki/Machine_learning",
    "https://www.weather.com/weather/today",
    "https://maps.google.com/maps",
    "https://translate.google.com",
    "https://www.spotify.com/premium",
    "https://www.netflix.com/browse",
    "https://www.zoom.us/join",
    "https://slack.com/workspace",
    "https://www.dropbox.com/home",
    "https://www.notion.so/workspace",
    "https://calendar.google.com",
    "https://www.figma.com/files",
    "https://www.canva.com/design",

    # Arabic legitimate sites
    "https://www.alarabiya.net/last-page",
    "https://www.aljazeera.net/news",
    "https://sabq.org",
    "https://www.spa.gov.sa",
    "https://www.moe.gov.sa",
    "https://www.absher.sa",
    "https://www.stc.com.sa/personal",
    "https://www.mobily.com.sa",
    "https://www.alrajhibank.com.sa",
    "https://www.samba.com/en/personal.html",

    # Simple clean URLs
    "https://example.com",
    "https://www.company.com/about",
    "https://blog.medium.com/latest",
    "https://www.producthunt.com",
    "https://news.ycombinator.com",
    "https://www.craigslist.org",
    "https://www.quora.com",
    "https://www.pinterest.com",
    "https://www.tumblr.com",
    "https://www.twitch.tv",
]


def train():
    """Train the URL phishing classifier and save model artifacts."""
    # Build feature matrix from URLs
    all_urls = PHISHING_URLS + SAFE_URLS
    labels = [1] * len(PHISHING_URLS) + [0] * len(SAFE_URLS)

    features = [extract_url_features(url) for url in all_urls]
    X = np.array(features)
    y = np.array(labels)

    # Save dataset to CSV
    os.makedirs(DATA_DIR, exist_ok=True)
    df = pd.DataFrame(features, columns=URL_FEATURE_NAMES)
    df["url"] = all_urls
    df["label"] = labels
    csv_path = os.path.join(DATA_DIR, "url_dataset.csv")
    df.to_csv(csv_path, index=False)
    print(f"[+] Dataset saved: {csv_path} ({len(df)} samples)")

    # Cross-validation score
    cv_scores = cross_val_score(
        RandomForestClassifier(n_estimators=200, max_depth=12, random_state=42, class_weight="balanced"),
        X, y, cv=5, scoring="accuracy"
    )
    print(f"[+] Cross-validation accuracy: {cv_scores.mean():.4f} (+/- {cv_scores.std():.4f})")

    # Train/test split for final evaluation
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        random_state=42,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    print("\n[+] Classification Report:")
    print(classification_report(y_test, y_pred, target_names=["Safe", "Phishing"]))
    print(f"[+] Test Accuracy: {accuracy_score(y_test, y_pred):.4f}")

    # Feature importances
    print("\n[+] Feature Importances:")
    for name, imp in sorted(zip(URL_FEATURE_NAMES, model.feature_importances_), key=lambda x: -x[1]):
        print(f"    {name}: {imp:.4f}")

    # Retrain on full dataset for production use
    model_final = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        random_state=42,
        class_weight="balanced",
    )
    model_final.fit(X, y)

    # Save model
    os.makedirs(MODELS_DIR, exist_ok=True)
    model_path = os.path.join(MODELS_DIR, "url_model.pkl")
    joblib.dump(model_final, model_path)
    print(f"\n[+] URL model saved to {model_path}")


if __name__ == "__main__":
    train()
