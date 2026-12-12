# معمارية المشروع الثاني — منصة كشف التهديدات والاستخبارات السيبرانية

## 1. الدور في بيئة SOC المعيارية

هذه المنصة مستهلك رسمي لمخرجات **المشروع الأول**:

- `normalized-event.v1` — الحدث الموحّد ECS + `soc.*`.
- `alert.v1` — التنبيه الأوّلي وقراره.

وهي **لا تجمع السجلات** ولا تفكّ ترميزها ولا تعيد بناء طبقة التطبيع. دورها يبدأ بعد التسليم:

> ربط الأحداث · إثراء CTI · تصنيف MITRE ATT&CK · كشف الشذوذ · إدارة الحوادث · تمكين التنقيب.

الاستجابة والاحتواء وSOAR خارج النطاق — مسؤولية المشروع الثالث.

---

## 2. مبادئ التصميم

| المبدأ | التطبيق |
|---|---|
| **استقلال كامل** | قاعدة بيانات ومنافذ وواجهة ومصادقة مستقلة. تعطيل المشروع الأول لا يُفقد الحوادث المحفوظة. |
| **عقد لا افتراضات** | كل حقل يُقرأ من `event`/`alert` حسب المخطط المنشور، مع `additionalProperties` متسامح. |
| **at-least-once مع إلغاء تكرار** | `event_id` و`alert_id` مفاتيح أساسية. التكرار يُحصى ولا يُخزَّن مرتين. |
| **لا إسقاط صامت** | كل دفعة تُسجَّل في `handoff_batches` مع سبب الرفض أو أخطاء المعالجة. |
| **الخادم يُقرّر** | كل قراءة/كتابة تمر بالـ API مع JWT وRBAC؛ إخفاء زر ليس صلاحية. |
| **التفسير قبل الحدّة** | كل حادث يحمل القاعدة، الكيان، عدد الأحداث، MITRE، ودرجة الثقة. |

---

## 3. المكوّنات

```mermaid
flowchart TB
  P1["المشروع 1<br/>soc-platform"]

  subgraph P2["Project 2 — Threat Intelligence"]
    WH["Webhook Receiver<br/>HMAC + skew"]
    PULL["Pull Connector<br/>cursor + ack"]
    BATCH[("handoff_batches")]
    ING["Ingest Service<br/>classify · normalize · dedup"]
    CTI["CTI Enrichment<br/>IOC index + matches"]
    COR["Correlation Engine<br/>temporal rules"]
    ANO["Anomaly Engine<br/>Welford baselines"]
    ML["Network Flow Model<br/>LightGBM"]
    MIT["MITRE Mapper"]
    INC[("incidents · notes · links")]
    API["FastAPI<br/>JWT · RBAC · audit"]
    UI["React RTL Dashboard"]
  end

  P1 -->|"NDJSON + HMAC"| WH
  P1 -->|"GET records.ndjson"| PULL
  WH --> BATCH
  PULL --> BATCH
  BATCH --> ING
  ING --> CTI
  CTI --> MIT
  ING --> COR
  ING --> ANO
  ING --> ML
  COR --> INC
  ANO --> INC
  ML --> INC
  INC --> API
  ING --> API
  API --> UI
```

| المكوّن | الملفات | المسؤولية |
|---|---|---|
| الاستقبال | `api/ingest_api.py` + `services/ingest.py` | التحقق، التحليل، التصنيف، الحفظ |
| الموصّل | `services/connector.py` | سحب دوري، تسجيل دخول، إقرار مؤشر |
| الربط | `services/correlation.py` + `data/correlation_rules.json` | تحويل السلاسل إلى حوادث |
| الإثراء | `services/enrichment.py` | استخراج المرصودات ومطابقة IOC |
| MITRE | `services/mitre.py` + `data/attack.json` | تعيين التقنيات والتكتيكات والتغطية |
| الشذوذ | `services/anomaly.py` | خط أساس لكل كيان ودرجة z |
| نموذج ML | `services/ml.py` + `ml/train_network_model.py` | تقييم تدفقات الشبكة وإنتاج شذوذ ML |
| الواجهة | `frontend/src` | لوحة، حوادث، أحداث، CTI، تنقيب |

---

## 4. نموذج البيانات

| الجدول | الغرض | مفاتيح مهمة |
|---|---|---|
| `users` | حسابات المنصة | `username`, `role` |
| `audit_logs` | سجل التدقيق | `action`, `created_at` |
| `handoff_batches` | سجل كل دفعة واردة | `status`, `channel` |
| `events` | الأحداث الموحّدة | `event_id` رئيسي، فهارس زمنية/كيان |
| `alerts` | التنبيهات الأولية | `alert_id` رئيسي |
| `incidents` | الحوادث | `incident_key` فريد (إلغاء تكرار) |
| `incident_events` | ربط الحادث بالأحداث | فريد `(incident_id,event_id)` |
| `incident_notes` | ملاحظات التحقيق | `incident_id` |
| `iocs` | مؤشرات CTI | فريد `(ioc_type,value)` |
| `ioc_matches` | مطابقات IOC | فريد `(ioc_id,event_id,field)` |
| `baselines` | إحصاءات خط الأساس | فريد `(entity_type,entity_value,signal)` |
| `anomalies` | نتائج الشذوذ | `anomaly_key` فريد |
| `saved_hunts` | بحوث محفوظة | `owner` |
| `connector_state` | إعداد/مؤشرات السحب | صف واحد `default` |

الأنواع متوافقة مع PostgreSQL وSQLite. بيانات الوقت تمر عبر `UTCDateTime` الذي يخزّن UTC ويعيد aware datetime.

---

## 5. مسار الاستقبال

1. **التحقق من الحجم** (`P2_MAX_WEBHOOK_BYTES`).
2. **اختيار السرّ**: سرّ خاص بالاشتراك من `P2_HANDOFF_SECRETS` أو السرّ العام.
3. **التحقق من HMAC**:
   `sha256=<hex>` على `timestamp + "." + cursor + "." + raw_body` بمقارنة ثابتة الزمن.
4. **انحراف الساعة** أكبر من `P2_HANDOFF_MAX_SKEW_SECONDS` → رفض.
5. **تحليل NDJSON** سطراً سطراً؛ السطر الفاسد يُحصى ولا يُسقط الدفعة.
6. **التصنيف**:
   - يحتوي `alert_id` + `rule_id` ⇒ تنبيه.
   - يحتوي `event_id` + `event` ⇒ حدث.
7. **إلغاء التكرار** عبر مفاتيح رئيسية.
8. **الإثراء**: استخراج IP/domain/URL/hash/email ومطابقة فهرس IOC النشط.
9. **التصنيف MITRE** من `rule.mitre` أو من الكلمات المفتاحية.
10. **الربط والشذوذ** داخل savepoints منفصلة: فشل المحرك لا يُفقد الاستقبال.
11. **حفظ الدفعة** بحالة `processed` أو `processed_with_errors`.
12. إعادة `202` بعد الحفظ — والمشروع الأول يقدّم مؤشره بعد الاستجابة.

---

## 6. محرك الربط

كل قاعدة في `data/correlation_rules.json` تحتوي:

```json
{
  "id": "corr-brute-force",
  "window_seconds": 300,
  "group_by": "source_ip",
  "threshold": 5,
  "distinct_by": null,
  "conditions": {
    "actions": ["authentication_failure"],
    "categories": ["authentication"],
    "outcomes": ["failure"]
  },
  "requires_prior": null,
  "mitre": ["T1110"],
  "severity": "high",
  "risk": 82
}
```

خطوات التقييم:

1. اختيار أحدث حدث مطابق لكل `(rule, entity)` في الدفعة.
2. استعلام نافذة `window_seconds` لنفس مجموعة الكيان.
3. ترشيح الصفوف بنفس الشروط.
4. حساب العدد أو العدد المميّز (`distinct_by` مثل منافذ الوجهة).
5. التحقق من `requires_prior` إن وُجد (مثل نجاح بعد إخفاقات).
6. إنشاء/تحديث حادث بمفتاح `rule:entity:bucket`.

الحادث المفتوح يتحدّث؛ الحادث المغلق يُعاد فتحه عند تكرار النشاط. الأحداث تُربط في `incident_events` بلا تكرار.

**إضافة قاعدة جديدة:** أضف كائناً إلى الملف، وشغّل الاختبارات. لا حاجة لتغيير الكود إن كانت القاعدة ضمن الشروط المدعومة.

---

## 7. MITRE ATT&CK

- `data/attack.json` يحتوي مجموعة تكتيكات/تقنيات وكلمات مفتاحية عربية وإنجليزية.
- تُستخدم تقنيات القاعدة نفسها إن حُدِّدت.
- وإلا يُطابق النص (الرسالة، الفعل، مجموعات القاعدة، الوسوم) مع الكلمات.
- `GET /api/v1/mitre/matrix` يجمع الإشارات من الحوادث والتنبيهات ويعرض التغطية.

---

## 8. استخبارات التهديد (CTI)

- مؤشرات مدعومة: `ip`, `domain`, `url`, `sha256`, `md5`, `email`.
- الاستيراد: فردي، دفعي JSON، أو CSV عبر `POST /api/v1/cti/import/csv`.
- عند الاستقبال تُستخرج المرصودات من `source.ip`, `destination.ip`, `host.ip[]`, `source.domain`, `dns.question.name`, `file.hash.*`, `labels.url`, `http.request.url`, `labels.email`.
- المطابقة تضيف `cti:match` والوسوم، ترفع درجة الخطر، وتُنشئ `ioc_matches`.
- بذرة تجريبية آمنة: عناوين TEST-NET ونطاقات `example` وبصمة EICAR.

---

## 9. كشف الشذوذ

لكل `(entity_type, entity_value, signal)`:

1. نافذة زمنية `P2_ANOMALY_BUCKET_SECONDS` (افتراضياً 300 ثانية).
2. عند انتقال النافذة، تُضاف قيمة النافذة السابقة إلى إحصاء Welford:
   - `n += 1`
   - `delta = x - mean`
   - `mean += delta / n`
   - `m2 += delta * (x - mean)`
3. `std = sqrt(m2 / (n - 1))`.
4. `z = (observed - mean) / std`.
5. يُطلق الشذوذ إذا `n >= min_samples` و`z >= threshold` و`observed >= max(5, mean+1)`.

الإشارات الافتراضية:

- `events_per_bucket` لكل `source_ip` و`host`.
- `auth_failures_per_bucket` لكل `user` عند إخفاق مصادقة.

كل شذوذ ينتج حادثاً `source=anomaly`، ويمكن ترقيته يدوياً أيضاً.

### 9.1 نموذج حركة الشبكة (ML)

بالتوازي مع الخط الأساسي الإحصائي، يعمل نموذج LightGBM مُدرَّب على
`ALLinONE/allFlows.csv`:

- يُستبعد أي عمود مشتق من التسمية (أعمدة `icmp_*`/`tcp_*`/`udp_*` التي
  تحتوي أسماء الهجمات) لمنع تسريب الهدف.
- تُجرى عينات موزونة عبر نوافذ من الملف، ثم تُقارن عدة خوارزميات وتُختار
  الأفضل وفق F1 مع قيد FPR.
- أثناء الاستقبال، تُستخرج ميزات nfdump/silk من `payload` (أو `network`
  و`source.port` و`destination.port` والأعلام). إذا كانت التغطية أقل من
  `P2_ML_MIN_COVERAGE` أو عدد الميزات أقل من `P2_ML_MIN_FEATURES` يُترك
  الحدث للمحرك الإحصائي.
- عند تجاوز العتبة يُنشأ `Anomaly(signal=ml_network_flow)` وحادث
  `source=ml`، وتُضاف وسوم `ml:anomaly` و`ml:severity:*` إلى الحدث.
- النموذج يُحمَّل كسولاً من `P2_ML_MODEL_PATH`، ويمكن إعادة تحميله إدارياً
  عبر `POST /api/v1/ml/reload`.

---

## 10. دورة حياة الحادث

```text
new ──► triaged ──► investigating ──► contained ──► closed
  └──────────────────────────────────────────────► false_positive
```

- الإسناد عبر `assignee`.
- الملاحظات في `incident_notes` وتظهر في الخط الزمني.
- التصدير للمشروع الثالث: `GET /api/v1/incidents/{id}/export` بعقد `threat-incident.v1`.
- كل تحديث يُسجَّل في `audit_logs`.

---

## 11. الأمان

| الطبقة | التطبيق |
|---|---|
| كلمات السر | Argon2id |
| الجلسات | JWT HS256، صلاحية 8 ساعات افتراضياً |
| الأدوار | `admin`, `analyst`, `hunter`, `viewer` |
| الحماية | CORS مقيّد، ترويسات أمان، حد حجم الدفعة، حد محاولات الدخول |
| التدقيق | كل عملية حسّاسة |
| الأسرار | سرّ التوقيع من البيئة؛ اعتماد الموصّل الاختياري يُخزَّن للعمل الدوري ولا تُعيده الواجهة (ويُفضَّل رمز قصير العمر) |

---

## 12. المنافذ والتشغيل

| الخدمة | المنفذ |
|---|---|
| الواجهة | `5273` |
| API | `8100` |
| PostgreSQL | `5433` |
| Webhook (Project 1) | `http://host.docker.internal:8100/api/v1/ingest/webhook` |

`docker compose up -d --build` يشغّل الثلاثة. محلياً يمكن SQLite بلا خدمات إضافية.

---

## 13. سلوك الفشل والحدود

| الحالة | السلوك |
|---|---|
| توقيع خاطئ | `401` + دفعة `rejected` مع السبب |
| دفعة تحتوي أسطراً فاسدة | تُحفظ الصالحة، ويُحصى الفاسد |
| تكرار `event_id` | يُحصى، لا يُخزَّن ثانياً |
| فشل محرك الربط/الشذوذ | دفعة `processed_with_errors`، لا فقدان للاستقبال |
| انقطاع المشروع الأول | الاستقبال المحلي يعمل؛ الموصّل يسجّل الخطأ ويعيد المحاولة |
| سحب أُعيد بعد حفظ | إلغاء تكرار يمنع الازدواج |

حدود مقصودة: لا Kafka، لا تنفيذ استجابة، لا تعديل على الشبكة.
