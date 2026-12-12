# دليل التكامل مع المشروع الأول

## 1. عقد التسليم

المشروع الأول يسلّم **أحداثاً موحّدة فقط** (وليس سجلات خام) عبر:

- `POST /api/v1/ingest/webhook` — دفع موقّع.
- `GET /api/v1/handoff/subscriptions/{id}/records.ndjson` — سحب بمصادقة.

### ترويسات الدفع

| الترويسة | المعنى |
|---|---|
| `Content-Type` | `application/x-ndjson` |
| `X-SOC-Timestamp` | Unix seconds |
| `X-SOC-Next-Cursor` | مؤشر الدفعة |
| `X-SOC-Signature` | `sha256=<hex>` |
| `X-SOC-Subscription-ID` | معرّف الاشتراك |
| `X-SOC-Event-Count` | عدد السجلات |
| `X-SOC-Contract-Version` | `1.0` |
| `X-SOC-Replay` | `true` للترحيل التاريخي (اختياري) |

### حساب التوقيع

```text
message = timestamp + "." + next_cursor + "." + raw_request_body
signature = "sha256=" + HMAC-SHA256(secret, message).hexdigest()
```

شروط القبول:

- السرّ ≥ 32 بايت.
- فرق الزمن ≤ `P2_HANDOFF_MAX_SKEW_SECONDS` (افتراضياً 300 ثانية).
- مقارنة ثابتة الزمن.

### شكل الجسم

كل سطر JSON مستقل:

- حدث: مفتاحه `event_id` ويحتوي `event`, `collector`, `pipeline`.
- تنبيه: مفتاحه `alert_id` ويحتوي `rule_id`, `title`, `severity`.
- يمكن خلط النوعين في دفعة واحدة؛ المنصة تصنّف كل سطر.

---

## 2. الإعداد من البداية

### الخطوة 1: سرّ مشترك

القيمة موجودة في `.env` الخاص بهذا المشروع:

```text
P2_HANDOFF_SECRET=c9f4d8e2a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0
```

في `.env` الخاص بـ **soc-platform**:

```text
HANDOFF_WEBHOOK_ALLOWED_HOSTS=host.docker.internal,localhost,127.0.0.1
HANDOFF_WEBHOOK_SECRETS={"project_2":"c9f4d8e2a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0"}
```

أو استخدم السكربت الآمن (يأخذ نسخة احتياطية من `.env`):

```powershell
.\scripts\configure-project1-webhook.ps1
```

> أعد تشغيل خدمة `api` في المشروع الأول بعد التعديل. قائمة المضيفين تُطابق حرفياً؛ لا تستخدم مساراً أو منفذاً أو query string في القيمة.

### الخطوة 2: اشتراكان

أنشئهما بصلاحية `handoff:admin`:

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

أو:

```powershell
.\scripts\create-project1-subscriptions.ps1 `
  -Project1Api http://localhost:8000 `
  -AdminUser admin `
  -AdminPassword "<كلمة-سر-المشروع-1>"
```

### الخطوة 3: التحقق

```powershell
.\scripts\test-handoff.ps1
```

السكربت:

1. يقرأ السرّ من `.env`.
2. يفحص صحة المنصة.
3. يرسل 6 أحداث موقّعة من `203.0.113.66`.
4. يسجّل الدخول ويستعلم عن الأحداث والحوادث واللوحة.
5. يفشل إن لم يجد الأحداث.

النتيجة المتوقعة: `accepted=6`، حادث تخمين كلمات مرور، ومطابقة IOC.

---

## 3. السحب (Pull)

### في المشروع الأول

أنشئ اشتراكين بقناة `pull_ndjson` (لا `target_url`):

```json
{
  "name": "project-2-events-pull",
  "consumer": "project_2",
  "channel": "pull_ndjson",
  "resource": "events",
  "format": "full",
  "filters": {}
}
```

```json
{
  "name": "project-2-alerts-pull",
  "consumer": "project_2",
  "channel": "pull_ndjson",
  "resource": "alerts",
  "format": "full",
  "filters": {}
}
```

### في هذه المنصة

صفحة **الموصّل**:

1. عنوان المشروع الأول: `http://host.docker.internal:8000`.
2. اسم مستخدم وكلمة سر حساب له `handoff:read` (تُستخدم للحصول على JWT).
   - بديل: `Authorization` Bearer يدوي.
3. معرّف اشتراك الأحداث ومعرّف اشتراك التنبيهات.
4. فعّل السحب ثم **فحص الاتصال** ثم **سحب الآن**.

آلية العمل:

```text
GET  /api/v1/handoff/subscriptions/{id}/records.ndjson?cursor=...&limit=...
GET  →  X-Next-Cursor, X-Has-More
حفظ الأحداث (إلغاء تكرار)
POST /api/v1/handoff/subscriptions/{id}/cursor   {cursor}
```

لا يُحفظ المؤشر محلياً إلا بعد نجاح الإقرار. إعادة السحب آمنة.

---

## 4. الترحيل التاريخي (Replay)

من واجهة المشروع الأول: **التسليم → ترحيل تاريخي**، اختر:

- المورد: `events` أو `alerts`.
- الصيغة: `full`.
- المستهلك: `project_2`.

المنصة تستقبل الدفعات العادية (`X-SOC-Replay: true`) وتلغز التكرار عبر `event_id`/`alert_id`.

يمكن أيضاً اختبار المستقبل فقط:

```powershell
$env:SOC_TEST_WEBHOOK_SECRET = "<P2_HANDOFF_SECRET>"
$env:SOC_TEST_WEBHOOK_PORT = "8100"
# المستقبل المرجعي في المشروع الأول يستمع على / فقط؛ لا تستخدمه مع مسار /api/v1
```

استخدم بدلاً منه:

```powershell
.\scripts\test-handoff.ps1
```

---

## 5. خريطة الحقول

| حقل التسليم | الاستخدام في المشروع 2 |
|---|---|
| `event_id` | مفتاح إلغاء التكرار |
| `@timestamp` | توقيت الحدث والنوافذ الزمنية |
| `event.severity_label` | الخطورة والفرز |
| `event.action` / `outcome` | شروط قواعد الربط |
| `source.ip` / `destination.ip` | الكيانات ومطابقة IOC |
| `host.name` / `user.name` | تجميع الحوادث |
| `rule.id` / `rule.groups` | شروط القواعد والتصنيف |
| `rule.mitre` | تصنيف مباشر عند وجوده |
| `message` | بحث نصي وكلمات MITRE |
| `alert_id` / `rule_id` / `title` | التنبيهات الأولية |
| `tags` | فلاتر ووسوم |

---

## 6. استكشاف الأخطاء

| العرض | السبب المتوقع | الحل |
|---|---|---|
| `401 signature_mismatch` | السرّ مختلف بين المنصتين | وحّد `P2_HANDOFF_SECRET` و`HANDOFF_WEBHOOK_SECRETS["project_2"]` |
| `401 timestamp_out_of_window` | فرق ساعة | اضبط NTP أو ارفع `P2_HANDOFF_MAX_SKEW_SECONDS` مؤقتاً |
| `401 missing_signature_headers` | وسيط يحذف الترويسات | أرسل مباشرة إلى المنصة |
| `422` من المشروع الأول | عنوان Webhook غير مسموح | أضف المضيف إلى `HANDOFF_WEBHOOK_ALLOWED_HOSTS` |
| `delivery_failed` / `unreachable` | المنصة غير مشغّلة أو المنفذ مختلف | `docker compose ps` و`/api/v1/health` |
| `pull_failed_http_401` | رمز/JWT منتهٍ | أدخل بيانات دخول صحيحة أو رمزاً جديداً |
| `pull_failed_http_403` | الحساب بلا `handoff:read` | امنح الصلاحية |
| `cursor_ack_failed` | المؤشر غير موجود بعد | أعد المحاولة؛ السحب idempotent |
| لا حوادث بعد الأحداث | القواعد لم تبلغ الحد | أرسل سلسلة كاملة (6 إخفاقات) أو راجع `correlation_rules.json` |

---

## 7. قائمة تحقق قبل العرض

- [ ] `docker compose up -d` والخدمات سليمة.
- [ ] `/api/v1/health` يعيد `healthy`.
- [ ] `P2_HANDOFF_SECRET` = سرّ المشروع الأول.
- [ ] المضيف مسموح في المشروع الأول.
- [ ] اشتراك `events` نشط.
- [ ] اشتراك `alerts` نشط.
- [ ] `test-handoff.ps1` ينجح.
- [ ] لوحة القيادة تعرض أحداثاً وحادثاً واحداً على الأقل.
- [ ] مصفوفة MITRE تعرض إشارة `T1110`.
- [ ] صفحة CTI تعرض مطابقة `203.0.113.66`.
- [ ] `scripts/seed_demo.py` يعرض شذوذاً وحوادث إضافية.
