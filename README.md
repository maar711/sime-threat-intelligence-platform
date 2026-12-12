<div align="center">

# SIME Threat Intelligence Platform

### المشروع الثاني — منصة كشف التهديدات والاستخبارات السيبرانية

**تستقبل الأحداث الموحّدة والتنبيهات الأوّلية من المشروع الأول، تربطها، تُثريها، تكشف الشذوذ، وتصنّفها على مصفوفة MITRE ATT&CK — في منصة مستقلة تماماً.**

</div>

<p align="center">
  <img src="docs/dashboard.png" alt="لوحة قيادة منصة كشف التهديدات" width="100%" />
</p>

---

> **حالة المشروع:** قيد التطوير المستمر — النسخة الحالية قابلة للتشغيل والاختبار، وتُضاف تحسينات دورياً.

## موقعها في منظومة SIME

| # | المشروع | الدور | المستودع |
|---|---|---|---|
| 1 | **SIME SOC Platform** | جمع السجلات، توحيد ECS، الكشف الأوّلي، والتسليم الموقّع | [sime-soc-platform](https://github.com/maar711/sime-soc-platform) |
| 3 | **SIME Incident Response** | إدارة الحالات، الأدلة وسلسلة الحيازة، والاستجابة | [sime-incident-response-platform](https://github.com/maar711/sime-incident-response-platform) |

تستقبل هذه المنصة (`project_2`) تسليمات المشروع الأول، وتُصدّر حوادثها إلى المشروع الثالث عبر عقد `threat-incident.v1`.

## لقطات من الواجهة

<p align="center">
  <img src="docs/screenshots/02-dashboard.png" width="49%" alt="لوحة القيادة" />
  <img src="docs/screenshots/03-ai-model.png" width="49%" alt="نموذج كشف التهديدات" />
</p>
<p align="center">
  <img src="docs/screenshots/04-incidents.png" width="49%" alt="إدارة الحوادث" />
  <img src="docs/screenshots/01-login.png" width="49%" alt="تسجيل الدخول" />
</p>

> لقطات مأخوذة من النسخة قيد التشغيل عبر Edge headless، بلا أخطاء console.

---

## تطبيق النموذج المستقل (Flask)

الكود المصدري لتطبيق النموذج المستقل ذي الواجهة العربية والتقاط الشبكة المباشر متاح في [`standalone-model/`](standalone-model/):

- واجهة Flask: لوحة تحكم، نموذج تنبؤ، تقارير، والـتـقاط مباشر.
- API: `/api/status` · `/api/features` · `/api/predict` · `/api/live/interfaces|start|stop|results|stats`.
- التشغيل:

```bash
cd standalone-model
pip install -r requirements.txt
python app.py
# http://127.0.0.1:5000
```

- الالتقاط المباشر يتطلب **Npcap** على Windows + حزمة **scapy** (مضمّنة في `requirements.txt`)، ويعمل باستمرار حتى تضغط إيقاف.
- ملفات النموذج المدرّب مضمّنة (`soc_model_ensemble.joblib` و`soc_ids_v2/model.joblib`)، بينما البيانات الضخمة (`allFlows.csv`) غير مضمّنة؛ راجع [`standalone-model/README.md`](standalone-model/README.md).

<p align="center">
  <img src="standalone-model/docs/screenshots/01-dashboard.png" width="49%" alt="واجهة النموذج المستقل" />
  <img src="standalone-model/docs/screenshots/02-live-capture.png" width="49%" alt="الالتقاط المباشر" />
</p>

---

## لماذا منصة مستقلة؟

هذا المشروع **لا يعيد بناء طبقة الجمع** في المشروع الأول. هو مستهلك رسمي (`project_2`) لعقد التسليم `handoff-event.v1` و`alert.v1`، ويستقبل البيانات بطريقتين:

| القناة | الاستخدام | المسار |
|---|---|---|
| **Webhook Push** | تسليم لحظي موقّع بـ HMAC-SHA256 | `POST /api/v1/ingest/webhook` |
| **Pull NDJSON** | سحب تاريخي/دوري بمؤشر مستقل | عامل الموصّل الخلفي |

> الفصل الكامل يعني إمكانية تشغيل المشروعين على نفس الجهاز أو على مضيفين مختلفين، وإيقاف أحدهما دون تعطيل الآخر.

---

## القدرات

| الوحدة | ما تقدّمه |
|---|---|
| **الاستقبال** | Webhook موقّع + تحقق انحراف الساعة + إلغاء تكرار `event_id`/`alert_id` + سجل دفعات دائم |
| **الموصّل** | Pull من المشروع الأول، مؤشر مستقل، إقرار تلقائي، إعادة محاولة، تشغيل يدوي |
| **الربط** | قواعد ارتباط زمنية (brute force، port scan، نجاح بعد فشل، حركة جانبية، ويب) تُنشئ حوادث |
| **MITRE ATT&CK** | تعيين تلقائي للتكتيكات والتقنيات + مصفوفة تغطية تفاعلية |
| **CTI** | مخزن IOC (IP/domain/URL/hash/email) + تطبيع + مطابقة تلقائية + استيراد JSON/CSV + تفعيل/تعطيل + مطابقات |
| **كشف الشذوذ** | خط أساس إحصائي (Welford/EWMA لكل كيان) + درجات z + حوادث شذوذ |
| **إدارة الحوادث** | حالات، إنشاء يدوي، إسناد، ملاحظات، خط زمني، ربط/فصل الأحداث، درجات خطر وثقة |
| **التنقيب** | استعلام مرن + تجميعات + عمليات بحث محفوظة |
| **اللوحة** | مؤشرات لحظية، توزيع الخطورة، أعلى الكيانات، حالة الموصّل |
| **سجل الاستقبال** | دفعات Webhook وسحب، توقيع، تكرار، أخطاء، وتفاصيل كل دفعة |
| **إعادة التشغيل** | تصدير NDJSON تاريخي للأحداث والتنبيهات للمشروع الثالث |
| **التحصين** | سياسة كلمات سر، حارس إعدادات الإنتاج، ترويسات أمان، وحد للمحاولات |
| **نموذج حركة الشبكة** | LightGBM مدرّب على ALLinONE مع تنظيف تسريبات التسمية، تقييم حي، ودمج تلقائي في الاستقبال |
| **الحوكمة** | مستخدمون، أدوار RBAC، JWT، Argon2id، سجل تدقيق |

---

## نموذج الذكاء الاصطناعي

مجلد `ALLinONE` يحتوي مجموعة تدفقات شبكة ضخمة (‏25 GiB). أُعيد تدريب نموذج خاص بهذه المنصة، مع استبعاد أعمدة التسريب التي كانت تمنح النموذج القديم دقة وهمية 100% (الأعمدة `icmp_*` و`tcp_*` و`udp_*` التي تحتوي أسماء الهجمات حرفياً).

**اختيار الخوارزمية:** قورنت خمس خوارزميات على مجموعة اختبار معزولة (25%) بعد أخذ عينات موزونة عبر 80 نافذة من الملف. الفائز هو **LightGBM**:

| الخوارزمية | F1 | Recall | FPR | ROC AUC |
|---|---:|---:|---:|---:|
| **LightGBM (المختار)** | **0.9864** | **0.9943** | **0.0059** | **0.9998** |
| HistGradientBoosting | 0.9854 | 0.9901 | 0.0052 | 0.9998 |
| RandomForest | 0.9852 | 0.9948 | 0.0066 | 0.9997 |
| ExtraTrees | 0.9800 | 0.9818 | 0.0059 | 0.9980 |
| LogisticRegression | 0.2356 | 0.1547 | 0.0428 | 0.8608 |
| Isolation Forest (غير مراقب) | 0.0151 | 0.0090 | 0.0506 | 0.3632 |

- الحجم: 314,540 عينة بعد إزالة 58,438 صفاً مكرراً؛ 11 نوع هجوم.
- الميزات: 17 ميزة تدفق (مدة، منافذ، بروتوكول، أعلام TCP، حزم/بايتات، AS، TOS) بعد إسقاط المعرّفات والعناوين الخام والأعمدة الثابتة.
- المخرجات: `backend/app/data/models/network_flow_model.joblib` وتقرير JSON بجانبه.
- التشغيل: `cd backend && python ml/train_network_model.py` (أو `--quick` للتجربة).
- التقييم الحي: `POST /api/v1/ml/score` و`POST /api/v1/ml/score/batch`، والحالة عبر `GET /api/v1/ml/status`.
- الدمج: أي حدث يحمل حقول تدفق كافية (تغطية ≥ 75% و10 ميزات) يُقيَّم تلقائياً أثناء الاستقبال؛ عند تجاوز العتبة (0.46) يُنشأ شذوذ `ml_network_flow` وحادث `source=ml`.
- الأحداث العادية (syslog/EDR بلا حقول تدفق) تُترك للمحرك الإحصائي بدل إجبارها على تخمين.

---

## المعمارية

```mermaid
flowchart LR
  P1["المشروع 1<br/>soc-platform"] -->|"Webhook موقّع HMAC<br/>NDJSON"| ING["الاستقبال<br/>تحقق + إلغاء تكرار"]
  P1 -->|"Pull NDJSON<br/>cursor + ack"| CON["الموصّل"]
  ING --> STORE[("PostgreSQL<br/>events · alerts · batches")]
  CON --> STORE
  STORE --> ENR["الإثراء<br/>CTI + MITRE + خطر"]
  ENR --> COR["محرك الربط<br/>قواعد زمنية"]
  ENR --> ANO["كشف الشذوذ<br/>خط أساس إحصائي"]
  ENR --> ML["نموذج LightGBM<br/>حركة الشبكة"]
  COR --> INC["الحوادث"]
  ANO --> INC
  ML --> INC
  ENR --> INC
  INC --> UI["لوحة React<br/>RTL"]
  STORE --> UI
```

---

## التشغيل السريع

### 1) محلياً بـ Docker

```bash
cd threat-intel-platform
# ملف .env محلي جاهز للتجربة. استخدم .env.example فقط إذا أردت إعادة الضبط من الصفر.
docker compose up -d --build
```

| الخدمة | العنوان |
|---|---|
| الواجهة | <http://localhost:5273> |
| الـ API | <http://localhost:8100> |
| Swagger | <http://localhost:8100/docs> |
| الصحة | <http://localhost:8100/api/v1/health> |
| PostgreSQL | `localhost:5433` |

بيانات الدخول للتجربة الحالية في `.env`:

```text
admin / admin
```

> كلمة السر `admin` للتجربة المحلية فقط. غيّرها فوراً قبل أي استخدام خارج جهاز التطوير (`python -m app.cli reset-password --username admin --password "<قوية>"`).

### 2) تشغيل بلا Docker (SQLite)

```bash
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8100
```

```bash
cd frontend
npm install
npm run dev
```

---

## ربط المشروع الأول بهذه المنصة

### الخطوة 1: سرّ التوقيع

في `.env` الخاص بـ **soc-platform** أضف:

```text
HANDOFF_WEBHOOK_ALLOWED_HOSTS=host.docker.internal,localhost,127.0.0.1
HANDOFF_WEBHOOK_SECRETS={"project_2":"<سرّ-عشوائي-32-بايت-على-الأقل>"}

# في هذه المنصة، نفس السرّ:
P2_HANDOFF_SECRET=<نفس-السرّ>
```

توليد السرّ:

```bash
openssl rand -hex 32
```

### الخطوة 2: إنشاء اشتراكين في المشروع الأول

أنشئ اشتراكاً للأحداث وآخر للتنبيهات (صلاحية `handoff:admin`):

```json
{
  "name": "project-2-events",
  "consumer": "project_2",
  "channel": "webhook",
  "resource": "events",
  "format": "full",
  "filters": {},
  "target_url": "http://host.docker.internal:8100/api/v1/ingest/webhook",
  "secret_ref": "project_2"
}
```

```json
{
  "name": "project-2-alerts",
  "consumer": "project_2",
  "channel": "webhook",
  "resource": "alerts",
  "format": "full",
  "filters": {},
  "target_url": "http://host.docker.internal:8100/api/v1/ingest/webhook",
  "secret_ref": "project_2"
}
```

أو شغّل السكربت الجاهز:

```powershell
.\scripts\create-project1-subscriptions.ps1 `
  -Project1Api http://localhost:8000 `
  -AdminUser admin `
  -AdminPassword "<كلمة-سر-المشروع-1>" `
  -Project2Url http://host.docker.internal:8100/api/v1/ingest/webhook
```

### الخطوة 3: التحقق

```powershell
.\scripts\test-handoff.ps1 -Secret "<نفس-السرّ>"
```

يفحص صحة المنصة ثم يرسل دفعة تجريبية موقّعة إلى مسار الـ Webhook، ويتحقق من ظهورها في قاعدة البيانات عبر الـ API.

### البديل: السحب (Pull)

في صفحة **الموصّل** داخل المنصة أدخل:

- عنوان المشروع الأول: `http://host.docker.internal:8000`
- اسم مستخدم وكلمة سر حساب له صلاحية `handoff:read` (تُستخدم للحصول على JWT تلقائياً)
- معرّف اشتراك الأحداث ومعرّف اشتراك التنبيهات (قناة `pull_ndjson`)
- مؤشراً مستقلاً لكل مورد

ثم اضغط **فحص الاتصال** و**سحب الآن**.

---

## بنية المشروع

```text
threat-intel-platform/
├── backend/
│   ├── app/
│   │   ├── api/            # auth, ingest, events, alerts, incidents, mitre,
│   │   │                   # cti, anomalies, hunt, dashboard, connector, health
│   │   ├── core/           # config, security, db, constants
│   │   ├── services/       # ingest, correlation, enrichment, mitre, anomaly, ml, connector
│   │   ├── data/           # attack.json, correlation_rules.json, ioc_seed.json,
│   │   │                   # models/network_flow_model.joblib + report.json
│   │   ├── models.py       # PostgreSQL / SQLite models
│   │   └── main.py
│   ├── ml/                 # leakage-safe training and algorithm selection
│   ├── tests/              # unit + API tests
│   └── requirements.txt
├── frontend/               # React 18 + TypeScript + Vite (RTL)
├── scripts/                # onboarding, signed test sender, demo seed
├── docs/
│   ├── ARCHITECTURE.md
│   ├── INTEGRATION.md
│   └── TEST-PLAN.md
├── docker-compose.yml
├── .env.example
└── Makefile
```

---

## عقد الاستقبال

كل دفعة Webhook تصل كـ `application/x-ndjson`. الترويسات المدعومة:

| الترويسة | الاستخدام |
|---|---|
| `X-SOC-Signature` | `sha256=<hex>` على `timestamp + "." + next_cursor + "." + raw_body` |
| `X-SOC-Timestamp` | Unix seconds — يُرفض ما انحرافُه أكبر من `P2_HANDOFF_MAX_SKEW_SECONDS` |
| `X-SOC-Next-Cursor` | مؤشر الدفعة (يُسجَّل معها) |
| `X-SOC-Subscription-ID` | معرّف الاشتراك المصدر |
| `X-SOC-Event-Count` | عدد السجلات |
| `X-SOC-Replay` | `true` للترحيل التاريخي |

التسليم **at-least-once**: المنصة تتعامل مع تكرار `event_id` و`alert_id` بأمان، وتعيد `202` بعد حفظ الدفعة ومعالجتها.

---

## الأمان

- **HMAC-SHA256** إلزامي، ومقارنة ثابتة الزمن.
- **JWT HS256** قصير العمر + **Argon2id** + سياسة كلمات السر (10+ أحرف، كبيرة/صغيرة/رقم).
- **حارس الإنتاج:** عند `P2_ENVIRONMENT=production` يرفض الإقلاع إذا كانت `P2_JWT_SECRET` أو `P2_ADMIN_PASSWORD` أو سرّ التسليم افتراضية/ضعيفة.
- **RBAC**: `admin`, `analyst`, `hunter`, `viewer`.
- **نموذج ML**: يُحمَّل من مسار محلي فقط (`P2_ML_MODEL_PATH`)، ويسجّل التقييم بلا كشف بيانات حساسة، ولا يقيّم الأحداث منخفضة التغطية.
- **سجل تدقيق** لكل عملية حسّاسة.
- **CORS** مقيّد، وحد لحجم الطلب، وترويسات أمان.
- سرّ التوقيع وكلمة سر المسؤول من البيئة فقط. اعتماد الموصّل الاختياري (كلمة سر/رمز Pull) يُخزَّن في قاعدة البيانات، ويُقنَّع في كل استجابات الـ API، ويُنصح باستخدام رمز قصير العمر بدلاً من كلمة سر دائمة.

---

## الاختبارات

```bash
cd backend
pytest -q          # 25 اختباراً: وحدة + تدفّق API
ruff check app tests
```

```bash
cd frontend
npm run typecheck
npm run build
```

**تم التحقق فعلياً على هذه النسخة:**

- `25 passed` للخلفية، وRuff نظيف.
- بناء الواجهة ناجح (≈ 297 KB JS / ≈ 84 KB gzip).
- `docker compose up -d --build` ناجح على PostgreSQL 16.
- دفعة موقّعة من 6 أحداث ⇒ 202، حادث، و6 مطابقات IOC.
- دفعة تنبيه موقّعة ⇒ تنبيه + حادث.
- اختبار متصفح فعلي (Edge headless): دخول، لوحة، حوادث، تفاصيل، MITRE، CTI، شذوذ، تنقيب — بلا أخطاء console.
- موصّل Pull جُرّب مقابل مستقبل وهمي: 3 أحداث، مؤشر تقدّم بعد الإقرار فقط.

---

## خارج النطاق

الاستجابة الآلية، الاحتواء، SOAR، الحجب التلقائي — هذه مسؤولية **المشروع الثالث**. هذه المنصة تكتشف وتربط وتُثري وتُصنّف فقط، وتُصدّر الحوادث الجاهزة للمشروع الثالث عبر واجهة التصدير.

---

## الترخيص

مشروع تخرّج أكاديمي — كلية علوم الحاسوب وتقنية المعلومات، جامعة صنعاء.
