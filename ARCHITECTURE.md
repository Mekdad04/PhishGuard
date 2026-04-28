# PhishGuard - التوثيق الكامل للمشروع

## جدول المحتويات
1. [نظرة عامة](#نظرة-عامة)
2. [المعمارية](#المعمارية)
3. [هيكل المشروع](#هيكل-المشروع)
4. [قاعدة البيانات](#قاعدة-البيانات)
5. [نظام المصادقة](#نظام-المصادقة)
6. [ML Models](#ml-models)
7. [API Routes](#api-routes)
8. [Services](#services)
9. [UI Structure](#ui-structure)
10. [تدفق العمل](#تدفق-العمل)

---

## نظرة عامة

PhishGuard هو منصة ذكاء اصطناعي للكشف عن هجمات التصيد الاحتيالي (Phishing Detection Platform). يستخدم المشروع نماذج تعلم آلي مزدوجة (Email + URL) مع محرك قواعد (Rule-based) كاحتياطي، ويدعم المصادقة عبر JWT، ونظام أدوار (Roles)، ونظام تنبيهات (Alerts)، وواجهة مستخدم SaaS حديثة.

### الميزات الرئيسية
- **تحليل مزدوج**: تحليل البريد الإلكتروني والروابط بشكل منفصل أو مجمع
- **ML + Rules**: نماذج ML مع احتياطي قواعد للعناصر غير المعروفة
- **Ensemble Decision**: دمج النتائج بوزن 60% للبريد و 40% للرابط
- **Risk Score**: حساب درجة مخاطرة من 0 إلى 100
- **Explainability**: شرح مفصل بالعربية والإنجليزية مع الأسباب
- **Alert System**: تنبيهات تلقائية عند تجاوز عتبة المخاطرة
- **Authentication**: JWT مع HTTP-only cookies
- **Role-Based Access**: admin, analyst, viewer
- **Rate Limiting**: حماية من الهجمات
- **Modern UI**: واجهة SaaS داكنة مع Chart.js

---

## المعمارية

### الطبقات الرئيسية

```
┌─────────────────────────────────────────┐
│           UI Layer (Templates + JS)      │
│  index.html, dashboard.html, history...  │
└────────────────┬────────────────────────┘
                 │
┌────────────────▼────────────────────────┐
│         API Layer (FastAPI Routes)      │
│  auth, analyze, metrics, admin, retrain │
└────────────────┬────────────────────────┘
                 │
┌────────────────▼────────────────────────┐
│        Services Layer (Business Logic)  │
│  email_service, url_service, ensemble   │
│  explain_service, alert_service         │
└────────────────┬────────────────────────┘
                 │
┌────────────────▼────────────────────────┐
│         ML Layer (Model Manager)        │
│  model_manager (singleton) + predict     │
└────────────────┬────────────────────────┘
                 │
┌────────────────▼────────────────────────┐
│        Data Layer (Database + Utils)    │
│  database.py, models.py, feature_extractor│
└─────────────────────────────────────────┘
```

### تدفق البيانات

1. **طلب التحليل** → API Route
2. **API Route** → Service (email/url/ensemble)
3. **Service** → ML Model أو Rule Engine
4. **Result** → Explain Service (شرح + risk score)
5. **Alert Service** → إنشاء تنبيه إذا لزم الأمر
6. **Database** → حفظ النتيجة
7. **Response** → JSON structured response

---

## هيكل المشروع

```
phishguard_web-main/
├── app/
│   ├── api/
│   │   ├── deps.py              # Dependencies للمصادقة
│   │   ├── routes/
│   │   │   ├── auth.py          # تسجيل الدخول/التسجيل
│   │   │   ├── analyze.py       # نقاط نهاية التحليل
│   │   │   ├── metrics.py       # المقاييس والتاريخ
│   │   │   ├── admin.py         # إدارة المستخدمين والتنبيهات
│   │   │   └── retrain.py       # إعادة تدريب النماذج
│   ├── core/
│   │   ├── config.py            # إعدادات التطبيق
│   │   └── security.py          # JWT + bcrypt
│   ├── db/
│   │   ├── database.py          # عمليات CRUD والجداول
│   │   └── models.py            # Dataclasses
│   ├── ml/
│   │   ├── model_manager.py     # Singleton loader للنماذج
│   │   ├── predict.py           # طبقة توافق للتنبؤ
│   │   ├── train_email_model.py # تدريب نموذج البريد
│   │   └── train_url_model.py   # تدريب نموذج الرابط
│   ├── services/
│   │   ├── email_service.py     # تحليل البريد
│   │   ├── url_service.py       # تحليل الرابط
│   │   ├── ensemble_service.py  # دمج النتائج
│   │   ├── explain_service.py   # الشرح و risk score
│   │   └── alert_service.py     # التنبيهات
│   ├── utils/
│   │   └── feature_extractor.py # استخراج مميزات الروابط
│   ├── static/
│   │   ├── css/
│   │   │   └── app.css          # SaaS dark theme
│   │   └── js/
│   │       ├── common.js        # مشترك
│   │       ├── analyze.js       # منطق التحليل
│   │       ├── auth.js          # منطق المصادقة
│   │       ├── dashboard.js     # لوحة التحكم
│   │       ├── history.js       # السجل
│   │       └── metrics.js       # المقاييس
│   ├── templates/
│   │   ├── _layout.html         # القالب الرئيسي
│   │   ├── index.html           # صفحة التحليل
│   │   ├── dashboard.html       # لوحة التحكم
│   │   ├── history.html         # السجل
│   │   ├── metrics.html         # المقاييس
│   │   ├── auth_login.html      # تسجيل الدخول
│   │   └── auth_register.html   # التسجيل
│   ├── schemas.py               # Pydantic models
│   └── main.py                  # نقطة الدخول
├── data/                        # قاعدة البيانات SQLite
├── models/                      # ML models (.pkl files)
├── .env                         # متغيرات البيئة
├── requirements.txt             # التبعيات
├── Dockerfile                   # Docker image
├── docker-compose.yml           # Docker compose
└── README.md                    # التوثيق الأساسي
```

---

## قاعدة البيانات

### الجداول

#### 1. users
جدول المستخدمين مع المصادقة والأدوار.

```sql
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,  -- bcrypt hash
    role TEXT NOT NULL DEFAULT 'viewer',  -- admin, analyst, viewer
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_login DATETIME
);
```

**Indexes**: email, role

#### 2. analysis_logs
جدول سجلات التحليل.

```sql
CREATE TABLE analysis_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,                    -- FK to users
    input_type TEXT NOT NULL,           -- email, url, combined
    email_text TEXT,
    url TEXT,
    label TEXT NOT NULL,                -- Safe, Suspicious, Phishing
    confidence REAL NOT NULL,           -- 0.0 to 1.0
    risk_score INTEGER DEFAULT 0,        -- 0 to 100
    risk_level TEXT DEFAULT 'low',      -- low, medium, high
    explanation TEXT NOT NULL,
    response_time REAL DEFAULT 0,
    input_length INTEGER DEFAULT 0,
    input_size INTEGER DEFAULT 0,
    client_ip TEXT,
    user_agent TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);
```

**Indexes**: created_at, label, user_id, risk_score

#### 3. alerts
جدول التنبيهات.

```sql
CREATE TABLE alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id INTEGER,                      -- FK to analysis_logs
    user_id INTEGER,                     -- FK to users
    label TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',  -- new, resolved
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (log_id) REFERENCES analysis_logs(id) ON DELETE SET NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);
```

**Indexes**: status, created_at

### عمليات CRUD الرئيسية

**Users**:
- `create_user(email, password_hash, role)` - إنشاء مستخدم
- `get_user_by_email(email)` - البحث بالبريد
- `get_user_by_id(user_id)` - البحث بالمعرف
- `update_last_login(user_id)` - تحديث آخر دخول
- `list_users()` - قائمة المستخدمين
- `update_user_role(user_id, role)` - تحديث الدور
- `set_user_active(user_id, is_active)` - تفعيل/تعطيل

**Analysis Logs**:
- `log_analysis(...)` - حفظ نتيجة التحليل
- `get_stats()` - إحصائيات عامة
- `get_recent(limit)` - آخر السجلات
- `get_history(limit, user_id)` - السجل التفصيلي
- `get_activity_timeline(days)` - الجدول الزمني للنشاط
- `get_high_confidence_logs(min_confidence, limit)` - للإعادة التدريب

**Alerts**:
- `create_alert(...)` - إنشاء تنبيه
- `list_alerts(status, limit)` - قائمة التنبيهات
- `update_alert_status(alert_id, status)` - تحديث الحالة
- `count_alerts_by_status()` - عد التنبيهات حسب الحالة

---

## نظام المصادقة

### JWT + HTTP-only Cookies

**التدفق**:

1. **تسجيل الدخول**:
   - المستخدم يرسل `email + password`
   - التحقق من قاعدة البيانات باستخدام `verify_password()`
   - إنشاء JWT token باستخدام `create_access_token()`
   - تخزين token في HTTP-only cookie
   - إرجاع بيانات المستخدم

2. **التحقق من المصادقة**:
   - `get_current_user_optional()` - يقرأ token من header أو cookie
   - `decode_access_token()` - يفك تشفير JWT
   - التحقق من المستخدم في قاعدة البيانات
   - إرجاع بيانات المستخدم أو None

3. **الأدوار (Roles)**:
   - `require_roles(*allowed)` - dependency للتحقق من الأدوار
   - `role_in(user, roles)` - التحقق من دور المستخدم

### الأدوار

- **admin**: صلاحيات كاملة (إدارة المستخدمين، التنبيهات، إعادة التدريب)
- **analyst**: الوصول للمقاييس والسجل والتنبيهات
- **viewer**: الوصول للتحليل والسجل الشخصي فقط

### bcrypt Password Hashing

```python
# Hashing
password_hash = hash_password(plain_password)

# Verification
is_valid = verify_password(plain_password, password_hash)
```

---

## ML Models

### ModelManager (Singleton)

**المسار**: `app/ml/model_manager.py`

**الغرض**: تحميل النماذج بشكل كسول (lazy loading) وإعادة تحميلها عند الحاجة.

**النماذج المحملة**:
- `email_model.pkl` - Logistic Regression + TF-IDF
- `vectorizer.pkl` - Word and Char vectorizers
- `url_model.pkl` - RandomForest + Feature Extractor

**الطرق الرئيسية**:
- `is_available()` - التحقق من توفر النماذج
- `predict_email(text)` - التنبؤ للبريد
- `predict_url(url)` - التنبؤ للرابط
- `top_email_features(text, top_n)` - أهم الكلمات المؤثرة
- `url_feature_importance(url)` - أهم مميزات الرابط
- `reload()` - إعادة تحميل النماذج من القرص
- `version` - إصدار النموذج (من ملف VERSION)

### Email Model

**الخوارزمية**: Logistic Regression + TF-IDF

**المميزات**:
- Word-level TF-IDF
- Char-level TF-IDF (للتعامل مع الأخطاء الإملائية)

**التدريب**: `app/ml/train_email_model.py`

### URL Model

**الخوارزمية**: RandomForest + Feature Extractor

**المميزات** (13 feature):
- url_length, dot_count, hyphen_count
- has_https, has_ip, has_at
- suspicious_word_count
- tld_suspicious, many_subdomains
- contains_punycode, has_port
- path_depth, has_double_slash_redirect

**التدريب**: `app/ml/train_url_model.py`

### Rule-Based Fallback

عند عدم توفر النماذج، يتم استخدام محرك القواعد:

**Email Rules**:
- كلمات استعجال (urgent, immediately, act now)
- طلب تحقق (verify, confirm, update account)
- ذكر بيانات حساسة (password, OTP, code)
- مصطلحات مالية (bank, payment, invoice)
- وجود روابط
- كلمات عربية مشبوهة (عاجل، تحقق، كلمة المرور)
- استخدام مفرط لعلامات التعجب
- كلمات بحروف كبيرة
- طلب معلومات شخصية حساسة

**URL Rules**:
- وجود @ في الرابط
- استخدام IP بدل دومين
- HTTP بدون HTTPS
- TLD مريب (zip, mov, click, top, xyz...)
- عدد كبير من subdomains
- Punycode (xn--)
- طول الرابط كبير
- كلمات مشبوهة (login, verify, update, secure...)
- منفذ غير قياسي
- إعادة توجيه مريبة

---

## API Routes

### 1. Authentication Routes (`/api/auth`)

**POST /api/auth/register**
- تسجيل مستخدم جديد
- يتطلب: `email, password`
- يُنشئ JWT cookie
- يتطلب `ALLOW_PUBLIC_REGISTER=true`

**POST /api/auth/login**
- تسجيل الدخول
- يتطلب: `email, password`
- يُنشئ JWT cookie
- يحدّث `last_login`

**POST /api/auth/logout**
- تسجيل الخروج
- يحذف JWT cookie

**GET /api/auth/me**
- بيانات المستخدم الحالي
- يتطلب مصادقة

### 2. Analysis Routes (`/api`)

**POST /api/analyze-email**
- تحليل نص بريد إلكتروني
- يتطلب: `text`
- يُرجع: label, confidence, risk_score, reasons
- يدعم guest إذا `ALLOW_GUEST_ANALYZE=true`

**POST /api/analyze-url**
- تحليل رابط
- يتطلب: `url`
- يُرجع: label, confidence, risk_score, reasons

**POST /api/analyze**
- تحليل مدمج (بريد + رابط)
- يتطلب: `text` أو `url` أو كلاهما
- يستخدم ensemble service

### 3. Metrics Routes (`/api`)

**GET /api/stats**
- إحصائيات عامة (total, phishing, safe, suspicious)
- متوسط الثقة ووقت الاستجابة
- حالة ML models

**GET /api/metrics**
- مقاييس مفصلة (لـ admin, analyst)
- جدول زمني للنشاط (14 يوم)
- عد التنبيهات حسب الحالة

**GET /api/history**
- سجل التحليلات
- يدعم فلترة حسب المستخدم
- limit افتراضي 200

**GET /api/alerts**
- قائمة التنبيهات
- يتطلب admin أو analyst
- يدعم فلترة حسب الحالة

### 4. Admin Routes (`/api/admin`)

**GET /api/admin/users**
- قائمة المستخدمين
- يتطلب admin

**PATCH /api/admin/users/{user_id}/role**
- تحديث دور المستخدم
- يتطلب admin

**PATCH /api/admin/users/{user_id}/active**
- تفعيل/تعطيل المستخدم
- يتطلب admin

**GET /api/admin/alerts**
- قائمة التنبيهات
- يتطلب admin

**POST /api/admin/alerts/{alert_id}/resolve**
- حل تنبيه
- يتطلب admin

### 5. ML Routes (`/api`)

**POST /api/retrain**
- إعادة تدريب النماذج
- يتطلب admin
- يجمع عينات عالية الثقة من السجل
- يعيد تحميل النماذج من القرص

---

## Services

### 1. email_service.py

**الوظيفة**: تحليل نص البريد الإلكتروني.

**الطريقة الرئيسية**:
```python
def score_email(text: str) -> tuple:
    """Returns (label, confidence, reasons)"""
```

**التدفق**:
1. التحقق من توفر النماذج ML
2. إذا متاح: استخدام `_ml_score()`
3. إذا غير متاح: استخدام `_rule_score()`

**ML Score**:
- يستخدم `predict_email()`
- يستخرج أهم الكلمات المؤثرة
- يجمع أسباب النموذج + أنماط القواعد

**Rule Score**:
- يبحث عن أنماط مشبوهة (إنجليزية + عربية)
- يحسب score بناءً على عدد الأنماط
- يُرجع label بناءً على العتبات

### 2. url_service.py

**الوظيفة**: تحليل الرابط.

**الطريقة الرئيسية**:
```python
def score_url(url: str) -> tuple:
    """Returns (label, confidence, reasons)"""
```

**التدفق**:
1. التحقق من توفر النماذج ML
2. إذا متاح: استخدام `_ml_score()`
3. إذا غير متاح: استخدام `_rule_score()`

**ML Score**:
- يستخدم `predict_url()`
- يستخرج مميزات الرابط القابلة للقراءة
- يستخرج أهم المميزات من النموذج

**Rule Score**:
- يستخرج مميزات الرابط (13 feature)
- يتحقق من علامات مشبوهة
- يحسب score بناءً على الأوزان

### 3. ensemble_service.py

**الوظيفة**: دمج نتائج البريد والرابط.

**الطريقة الرئيسية**:
```python
def combine(email_result: tuple, url_result: tuple) -> tuple:
    """Returns (label, confidence, reasons)"""
```

**الخوارزمية**:
- وزن 60% للبريد، 40% للرابط
- override للثقة العالية (>85%)
- إذا كلاهما phishing: boost إلى 90%
- دمج الأسباب (max 8)

### 4. explain_service.py

**الوظيفة**: بناء شرح منظم وحساب risk score.

**الطرق الرئيسية**:
```python
def compute_risk_score(label: str, confidence: float, reasons: List[str]) -> int:
    """Returns 0-100 risk score"""

def build_structured_explanation(label: str, confidence: float, reasons: List[str]) -> Dict:
    """Returns structured JSON payload"""
```

**Risk Score Calculation**:
- Safe: base 0 + confidence * 0.25
- Suspicious: base 50 + (confidence - 50) * 0.4
- Phishing: base 70 + (confidence - 50) * 0.6
- إضافة وزن للأسباب (1.8 لكل سبب، max 15)

**Structured Response**:
```json
{
  "label": "Phishing",
  "label_ar": "تصيّد",
  "confidence": 0.9234,
  "risk_score": 85,
  "engine": "ml",
  "summary": "تصيّد • 92.3% • AI Engine (v1)",
  "reasons": ["لغة استعجال.", "طلب تحقق."],
  "text": "التصنيف: تصيّد\nالثقة: 92.3%\n..."
}
```

### 5. alert_service.py

**الوظيفة**: إنشاء تنبيهات عند تجاوز عتبة المخاطرة.

**الطريقة الرئيسية**:
```python
def maybe_trigger_alert(log_id, user_id, label, risk_score, summary) -> Optional[int]:
    """Creates alert if risk_score >= ALERT_RISK_THRESHOLD"""
```

**الشروط**:
- risk_score >= ALERT_RISK_THRESHOLD (افتراضي 80)
- label في (Phishing, Suspicious)

---

## UI Structure

### Templates

**_layout.html**
- القالب الرئيسي المشترك
- يحتوي على sidebar و topbar
- يحقن content من الصفحات الفرعية

**index.html**
- صفحة التحليل الرئيسية
- تدعم email, url, combined
- عرض النتائج مع الشرح
- animation للتحليل

**dashboard.html**
- لوحة التحكم
- إحصائيات عامة
- آخر التحليلات
- رسوم بيانية (Chart.js)

**history.html**
- سجل التحليلات
- جدول مع فلترة
- عرض تفاصيل كل تحليل

**metrics.html**
- مقاييس مفصلة
- رسوم بيانية للنشاط الزمني
- إحصائيات التنبيهات

**auth_login.html**
- صفحة تسجيل الدخول
- رابط للتسجيل إذا مسموح

**auth_register.html**
- صفحة التسجيل
- التحقق من صحة البريد وكلمة المرور

### JavaScript Files

**common.js**
- دوال مشتركة
- إدارة JWT cookie
- التحقق من المصادقة

**analyze.js**
- منطق صفحة التحليل
- إرسال طلبات API
- عرض النتائج
- animation للتحليل

**auth.js**
- منطق المصادقة
- تسجيل الدخول/التسجيل
- إدارة الأخطاء

**dashboard.js**
- تحميل الإحصائيات
- رسم الرسوم البيانية (Chart.js)
- تحديث البيانات دورياً

**history.js**
- تحميل السجل
- فلترة البيانات
- عرض التفاصيل

**metrics.js**
- تحميل المقاييس
- رسم الرسوم البيانية المتقدمة
- تحليل البيانات

### CSS

**app.css**
- SaaS dark theme
- Glass morphism effects
- Neon accents
- Responsive design
- Custom animations

---

## تدفق العمل

### تحليل بريد إلكتروني

```
1. المستخدم يرسل POST /api/analyze-email
   ↓
2. API Route يستدعي score_email()
   ↓
3. email_service يتحقق من توفر النماذج
   ↓
4. إذا متاح: يستخدم ML model
   - Vectorize text (TF-IDF)
   - Predict (Logistic Regression)
   - Extract top features
   ↓
5. إذا غير متاح: يستخدم rules
   - البحث عن أنماط مشبوهة
   - حساب score
   ↓
6. explain_service يبني structured response
   - حساب risk score
   - جمع الأسباب
   - بناء الشرح
   ↓
7. alert_service يتحقق من عتبة التنبيه
   ↓
8. database.log_analysis() يحفظ النتيجة
   ↓
9. إرجاع structured JSON response
```

### تحليل مدمج (Email + URL)

```
1. المستخدم يرسل POST /api/analyze
   ↓
2. API Route يستدعي:
   - score_email() للنص
   - score_url() للرابط
   ↓
3. ensemble_service.combine()
   - وزن 60% للبريد
   - وزن 40% للرابط
   - override للثقة العالية
   ↓
4. explain_service يبني structured response
   ↓
5. alert_service يتحقق من التنبيهات
   ↓
6. database.log_analysis() يحفظ النتيجة
   ↓
7. إرجاع structured JSON response
```

### تدفق المصادقة

```
1. المستخدم يرسل POST /api/auth/login
   ↓
2. API Route يتحقق من email في قاعدة البيانات
   ↓
3. verify_password() يتحقق من كلمة المرور
   ↓
4. create_access_token() يُنشئ JWT
   ↓
5. HTTP-only cookie تُحدّث
   ↓
6. update_last_login() يحدّث آخر دخول
   ↓
7. إرجاع user data + token
```

### تدفق إعادة التدريب

```
1. Admin يرسل POST /api/retrain
   ↓
2. API Route يستدعي get_high_confidence_logs()
   - يجمع عينات confidence >= 0.85
   ↓
3. Training scripts يمكن تشغيلها يدوياً:
   - app/ml/train_email_model.py
   - app/ml/train_url_model.py
   ↓
4. reload_models() يعيد تحميل النماذج
   ↓
5. إرجاع model_version الجديد
```

---

## متغيرات البيئة

```env
# Storage
PHISHGUARD_DB_PATH=data/phishguard.sqlite3
PHISHGUARD_MODELS_DIR=models

# Server
PHISHGUARD_DEBUG=false
PHISHGUARD_HOST=0.0.0.0
PHISHGUARD_PORT=8000

# ML Weights
EMAIL_WEIGHT=0.60
URL_WEIGHT=0.40

# Thresholds
HIGH_CONFIDENCE_OVERRIDE=0.85
PHISHING_THRESHOLD=0.65
SUSPICIOUS_THRESHOLD=0.35
ALERT_RISK_THRESHOLD=80

# JWT
JWT_SECRET=change-me
JWT_ALGORITHM=HS256
JWT_EXPIRE_MIN=720

# Admin Bootstrap
ADMIN_EMAIL=admin@phishguard.local
ADMIN_PASSWORD=Admin@12345

# Rate Limiting
RATE_LIMIT_ANALYZE=30/minute
RATE_LIMIT_LOGIN=5/minute

# Access Policies
ALLOW_GUEST_ANALYZE=true
ALLOW_PUBLIC_REGISTER=true
```

---

## الأمان

### Security Headers
- X-Content-Type-Options: nosniff
- X-Frame-Options: DENY
- Referrer-Policy: strict-origin-when-cross-origin
- Permissions-Policy: geolocation=(), camera=(), microphone=()
- Cross-Origin-Opener-Policy: same-origin

### Rate Limiting
- Analyze: 30/minute
- Login: 5/minute

### Password Security
- bcrypt hashing (cost factor 12)
- Minimum length: 8 characters

### JWT Security
- HTTP-only cookies
- SameSite: lax
- Configurable expiration
- Secret from environment

---

## النشر

### Docker

```bash
# Build
docker build -t phishguard .

# Run
docker-compose up
```

### Manual

```bash
# Install dependencies
pip install -r requirements.txt

# Set environment variables
cp .env.example .env
# Edit .env

# Run
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

---

## الصيانة

### إضافة نموذج جديد

1. تدريب النموذج وحفظه في `models/`
2. تحديث `ModelManager._load_once()` لتحميله
3. إضافة دوال في `predict.py`
4. تحديث service المناسب

### تعديل عتبات المخاطرة

عدّل متغيرات البيئة:
- `PHISHING_THRESHOLD`
- `SUSPICIOUS_THRESHOLD`
- `ALERT_RISK_THRESHOLD`

### إضافة endpoint جديد

1. إنشاء route file في `app/api/routes/`
2. إضافة router في `main.py`
3. إضافة dependency إذا لزم الأمر

---

## الأخطاء الشائعة

### bcrypt version error
**الحل**: استخدام bcrypt==4.0.1

### Model not found
**الحل**: تأكد من وجود ملفات النماذج في `models/`

### Database locked
**الحل**: تأكد من عدم وجود عملية أخرى تستخدم قاعدة البيانات

### JWT decode error
**الحل**: تأكد من تطابق JWT_SECRET بين الطلبات

---

## الدعم

للمساعدة أو الأسئلة، راجع README.md أو افتح issue في repository.
