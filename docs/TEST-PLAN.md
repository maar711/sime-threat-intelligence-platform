# خطة الاختبار — المشروع الثاني

## 1. الاختبارات الآلية

```bash
cd backend
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\python.exe -m ruff check app tests
```

النتيجة الحالية: **25 اختباراً ناجحاً** (15 وحدة + 10 API)، وRuff نظيف.

| الملف | التغطية |
|---|---|
| `test_ingest_unit.py` | HMAC صحيح/معدّل/منتهي، NDJSON، استخراج المرصودات |
| `test_correlation_unit.py` | شروط القواعد، الكيانات، تعيين MITRE |
| `test_pipeline_integration.py` | إدخال idempotent، ارتباط brute force، CTI، تنبيه→حادث، شذوذ |
| `test_api_flow.py` | Webhook→202، دخول، أحداث، حوادث، لوحة، رفض توقيع، رفض قراءة بلا رمز |
| `test_api_extensions.py` | حادث يدوي وربط/فصل أحداث، دورة حياة IOC واستيراد JSON، Replay NDJSON، سياسة كلمات السر، حالة/تقييم/دمج نموذج ML |

```bash
cd frontend
npm run typecheck
npm run build
```

النتيجة الحالية: بناء ناجح، حزمة JS ≈ 297 KB (≈ 84 KB gzip).

---

## 2. اختبار يدوي — سيناريو الاتصال الكامل

### أ) تشغيل المنصة

```powershell
cd threat-intel-platform
docker compose up -d --build
# أو محلياً
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --port 8100
```

### ب) التحقق من الصحة

```powershell
Invoke-RestMethod http://127.0.0.1:8100/api/v1/health | ConvertTo-Json -Depth 6
```

المتوقع: `status=healthy`، `database.ok=true`، `contract.consumer=project_2`.

### ج) إرسال دفعة موقّعة

```powershell
.\scripts\test-handoff.ps1
```

المتوقع:

```json
{
  "accepted": 6,
  "events_found_by_query": 6,
  "incidents_last_hour": 1
}
```

### د) فحص الواجهة

1. `http://localhost:5273` — دخول `admin / admin`.
2. لوحة القيادة: 6 أحداث، حادث واحد مفتوح، مطابقة IOC.
3. الحوادث: «هجوم تخمين كلمات المرور من 203.0.113.66» بخطورة عالية وتقنية `T1110`.
4. الأحداث: الأحداث الستة مع `cti:match`.
5. MITRE: `T1110` يحمل إشارة.
6. CTI: مطابقة لعنوان `203.0.113.66` من `sample-feed`.

### هـ) بيانات تجريبية كاملة

```powershell
cd backend
.\.venv\Scripts\python.exe ..\scripts\seed_demo.py
```

المتوقع: أحداث brute force وport scan وweb attack وmalware وanomaly، ومطابقات CTI، وحوادث متنوعة.

---

## 3. اختبار التكامل مع المشروع الأول

| # | الاختبار | المتوقع |
|---|---|---|
| 1 | `configure-project1-webhook.ps1` | تعديل `.env` مع نسخة احتياطية |
| 2 | `create-project1-subscriptions.ps1` | اشتراكان: events + alerts |
| 3 | فحص الاتصال من المنصة | `reachable=true` |
| 4 | ترحيل تاريخي للأحداث | `honest_status=delivered` في المشروع الأول |
| 5 | مراقبة `handoff_batches` | دفعات `processed` مع `signature_ok=true` |
| 6 | إعادة إرسال نفس الدفعة | `duplicates > 0` ولا تكرار في الأحداث |
| 7 | سحب Pull | `records > 0` والمؤشر يتقدم بعد الإقرار فقط |
| 8 | قطع اتصال المشروع الأول | المنصة تحتفظ بالبيانات وتُظهر خطأ الموصّل |

---

## 4. اختبارات الأمان

| الاختبار | المتوقع |
|---|---|
| توقيع `deadbeef` | `401` |
| توقيع صحيح بجسم معدّل | `401 signature_mismatch` |
| طابع زمني قديم | `401 timestamp_out_of_window` |
| قراءة `/events` بلا JWT | `401` |
| مستخدم `viewer` يحاول PATCH حادث | `403` |
| تسجيل دخول خاطئ 10 مرات | `429` بعد الحد |
| رفع CSV > 10MB | `413` |
| إعادة استخدام `event_id` | لا صف ثانٍ |

---

## 5. معايير القبول

- [ ] الصحة `healthy` مع PostgreSQL.
- [ ] Webhook موقّع ينجح، وغير الموقّع يُرفض.
- [ ] الأحداث idempotent.
- [ ] قاعدة brute force تُنشئ حادثاً واحداً فقط للسلسلة الواحدة.
- [ ] مطابقة IOC ترفع الخطر وتُسجّل `ioc_matches`.
- [ ] الشذوذ لا يُطلق قبل `min_samples`.
- [ ] المصفوفة تعرض التغطية والتقنيات.
- [ ] التنقيب يرجع نتائج مع تجميعات.
- [ ] الموصّل يسحب ويُقرّ المؤشر.
- [ ] الواجهة RTL وتبني بلا أخطاء TypeScript.
- [ ] لا أسرار في المستودع (`.env` مستبعد).

---

## 6. قيود معروفة

- SQLite مناسب للتطوير؛ PostgreSQL مطلوب للإنتاج.
- المحرّكات تعمل داخل عملية الـ API (لا طابور منفصل). للأحجام الكبيرة يُنصح بعامل مستقل.
- لا يوجد Kafka — التسليم عبر HTTP فقط، كما في نقطة تسليم المشروع الأول.
- لا استجابة/احتواء — مقصود ومُوثّق كنطاق المشروع الثالث.
