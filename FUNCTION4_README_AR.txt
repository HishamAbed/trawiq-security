TRAWIQ SECURITY - FUNCTION 4 (MACHINE LEARNING)
================================================

الحزمة دي بتكمل ملفات Function 4 فوق المشروع الحالي. لا تستبدل موديل V2 المحفوظ ولا تعيد تدريبه تلقائياً.

محتويات الحزمة:
- ml_models/train_v2.py: سكريبت التدريب الحالي (SGDClassifier + class weights + chunking).
- ml_models/predict.py: تشغيل التنبؤ على CSV يحتوي نفس الـ 69 Feature وبنفس أسماء الأعمدة.
- ml_models/evaluate_predictions_v2.py: تقييم التوقعات مقابل Label.
- ml_models/diagnose_predictions_v2.py: تحليل الأخطاء والـ confusion matrix وأضعف الفئات.
- ml_models/check_ml_v2.py: فحص ملفات الموديل والـ scaler والـ classes.
- ml_models/feature_schema_v2.json: ترتيب الـ 69 Feature المطلوب.
- tests/test_ml_predict_v2.py: اختبارات Predictor.

طريقة التركيب:
1) فك الضغط داخل جذر E:\TRAWIQ-Security مع الاحتفاظ بمجلدات ml_models و tests.
2) وافق على استبدال ml_models\predict.py فقط إذا سألك Windows. لا تستبدل ملفات saved ولا ملفات البيانات.
3) افتح PowerShell داخل المشروع وفعل البيئة:
   .\.venv\Scripts\Activate.ps1

الأوامر بالترتيب:
A) فحص الموديل المحفوظ:
   python -m ml_models.check_ml_v2

B) اختبارات Predictor:
   python -m unittest tests.test_ml_predict_v2 -v

C) إعادة توليد التوقعات (اختياري إذا كان الملف موجوداً وسليمًا، سيُكتب فوقه):
   python -m ml_models.predict --input data/processed/splits/test.csv --output data/processed/ml_predictions_v2.csv

D) حساب المقاييس:
   python -m ml_models.evaluate_predictions_v2

E) التشخيص التفصيلي:
   python -m ml_models.diagnose_predictions_v2

التقارير في:
   data/processed/ml_evaluation_v2/
   data/processed/ml_diagnostics_v2/

ملاحظات مهمة:
- لا تشغل train_v2.py الآن؛ الموديل الحالي موجود بالفعل. سكريبت التدريب يرفض الكتابة فوق artifacts موجودة، ويحتاج data/processed/shuffled/train_shuffled.csv.
- التقييم الحالي الذي أرسله المستخدم: Accuracy 82.7726%, Weighted F1 78.7508%, Macro F1 18.8441% على 564,745 صفًا.
- هذه الحزمة تضيف تشخيصاً قابلاً للتكرار، ولا تدّعي تحسين الدقة تلقائياً أو ضمان 90%/100%.
- الـ V2 model يحتاج 69 feature. الـ Flow Extractor الحالي في Function 2 ينتج 37 feature فقط؛ لذلك لا تعتبر الحزمة ربطاً مباشراً بين PCAP والـ ML. ربط الـ 37 بـ69 يحتاج تصميم feature mapping صحيح، وليس إضافة أعمدة وهمية.
- لا تعتمد على نتيجة Test Set في اختيار إعدادات متكررة؛ استخدم Validation Set للتجارب واحتفظ بالـ Test Set للتقييم النهائي.

معيار اكتمال Function 4:
- تدريب/تحميل موديل محفوظ + Predictor + Evaluation + Diagnostics + اختبارات + توثيق.
- تبقى جودة كشف الفئات النادرة وتحسين Macro F1 هدف تحسين منفصل، ولا نعلنها مكتملة الأداء قبل مراجعة تقارير التشخيص.
