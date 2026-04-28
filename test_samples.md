# PhishGuard Test Samples

## 🎯 **Phishing Emails (Should be detected)**

### **Account Suspension Scams**
```
URGENT: Your account has been compromised. Click here to verify your identity immediately or your account will be permanently closed within 24 hours.
```

```
ALERT: Unusual sign-in activity detected on your account from Russia. Please confirm your identity now to prevent unauthorized access.
```

```
Your account has been temporarily suspended due to suspicious activity. Click the link below to restore access: http://secure-verification.xyz/account/restore
```

### **Financial Scams**
```
Your payment of $499.99 has been processed. If you did not authorize this transaction, click here to dispute immediately.
```

```
Invoice #INV-28374 is overdue. Click to view and pay immediately to avoid penalties: http://invoice-payment-portal.com/pay
```

```
Congratulations! You have won a $1,000 Amazon gift card. Claim your prize now by clicking here!
```

### **Tech Support Scams**
```
Microsoft Alert: Your computer has been infected with a virus. Call this number immediately: 1-800-SCAM-NOW
```

```
Your Windows license has expired. Click to renew or your PC will be locked permanently.
```

### **Arabic Phishing**
```
عاجل: تم اكتشاف نشاط مريب على حسابك. يرجى تأكيد هويتك فوراً عبر الرابط التالي لتجنب إغلاق الحساب.
```

```
مبروك! لقد فزت بجائزة بقيمة 10,000 ريال. أدخل بياناتك لاستلام الجائزة فوراً.
```

## 🛡️ **Safe Emails (Should NOT be flagged)**

### **Business Communications**
```
Hi team, the weekly standup meeting is scheduled for tomorrow at 10 AM in the main conference room. Please find attached the quarterly report for Q3 2024.
```

```
Reminder: Project deadline is next Friday. Please submit your updates by Wednesday. Let me know if you have any questions.
```

```
The office will be closed next Monday for the public holiday. Enjoy your long weekend!
```

### **Personal Communications**
```
Hey! How was your weekend? Let's catch up over coffee sometime this week. Thanks for the dinner invitation!
```

```
Happy birthday! Hope you have a wonderful day celebrating with family and friends.
```

### **Legitimate Notifications**
```
Your order #ORD-45678 has been shipped and will arrive by Thursday. Tracking number: 1Z999AA10123456784
```

```
Your monthly bank statement for November 2024 is now available in your online banking portal.
```

```
Reminder: Your dentist appointment is tomorrow at 2:30 PM. Please arrive 10 minutes early.
```

### **Arabic Safe Emails**
```
مرحباً بالفريق، اجتماع المراجعة الأسبوعي يوم الأربعاء الساعة 10 صباحاً. تم رفع التقرير الشهري على المجلد المشترك.
```

```
تذكير: موعد تسليم المشروع يوم الخميس القادم. يرجى الالتزام بالمواعيد. شكراً لجهودكم المميزة في المشروع الأخير.
```

## 🔗 **Phishing URLs (Should be detected)**

### **Domain Spoofing**
```
http://arnazon.com/login
http://faceb00k-alert.com/view
http://docs-g00gle.com/view
http://paypal-security-center.com/verify
```

### **Suspicious Patterns**
```
http://amazon-secure-login.xyz/account/verify?id=12345
http://bankofamerica-online-security.com/update-info
http://microsoft-support-alert.tech/scan-now
http://apple-id-verification.icu/confirm
```

### **IP Address URLs**
```
http://192.168.1.100/bank/login
http://185.14.28.45/paypal/verify
http://45.67.89.12/amazon/update
```

### **Shortened Suspicious Links**
```
http://bit.ly/urgent-account-verify
http://tinyurl.com/winner-claim-prize
http://t.co/secure-login-now
```

### **Arabic Phishing URLs**
```
http://بنك-معلومات.كوم/تحقق
http://أمازون-آمن.نت/تسجيل-الدخول
http://واتساب-تحقق.كود/تأكيد
```

## 🌐 **Safe URLs (Should NOT be flagged)**

### **Legitimate Services**
```
https://www.amazon.com
https://github.com/user/repo
https://stackoverflow.com/questions/12345
https://www.linkedin.com/in/username
```

### **Educational Sites**
```
https://www.coursera.org/learn/machine-learning
https://www.khanacademy.org/math
https://www.edx.org/course/computer-science
https://www.udemy.com/course/python
```

### **News & Media**
```
https://www.bbc.com/news
https://www.cnn.com
https://www.aljazeera.net
https://www.reuters.com
```

### **Government Sites**
```
https://www.irs.gov
https://www.gov.uk
https://www.canada.ca
https://www.australia.gov.au
```

## 🧪 **Edge Cases to Test**

### **Borderline Cases**
```
Please update your account information for security purposes. (Legitimate-sounding but potentially phishing)
```

```
Click here to download your free e-book! (Safe marketing vs. malicious link)
```

### **Mixed Content**
```
Hi team, please review the attached document. Also, urgent: verify your account immediately to avoid suspension.
```

### **URL Variations**
```
https://amazon.com (safe)
http://amazon.com (less secure but legitimate)
http://arnazon.com (phishing)
```

## 📊 **Expected Results**

### **High Confidence Phishing (≥90%)**
- Account suspension emails with urgent language
- Financial scams with payment requests
- Domain spoofing URLs

### **Medium Confidence (60-89%)**
- Mixed legitimate/phishing content
- Suspicious but not clearly malicious URLs
- Marketing emails with urgent language

### **Low Confidence/Likely Safe (<60%)**
- Pure business communications
- Legitimate notifications
- Official company websites

## 🎯 **Testing Strategy**

1. **Start with obvious phishing** to confirm detection works
2. **Test safe content** to check for false positives
3. **Try edge cases** to evaluate threshold tuning
4. **Test Arabic content** for multilingual support
5. **Mixed email/URL analysis** for ensemble testing

## 📝 **Scoring Criteria**

- **True Positive**: Phishing correctly detected ✅
- **True Negative**: Safe content correctly allowed ✅
- **False Positive**: Safe content flagged as phishing ❌
- **False Negative**: Phishing not detected ❌

Test each sample and record:
- Detection result (Phishing/Suspicious/Safe)
- Confidence score
- Risk score (0-100)
- Engine used (ML vs Rule-based)
- Reasons provided
