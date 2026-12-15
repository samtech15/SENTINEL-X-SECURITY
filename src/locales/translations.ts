import type { AppLanguage, NavSection, RiskLevel, ScanStatus } from '../types/security';

export interface TranslationBundle {
  brandName: string;
  tagline: string;
  developer: string;
  nav: Record<NavSection, string>;
  riskLevels: Record<RiskLevel, string>;
  scanStatuses: Record<ScanStatus, string>;
  common: {
    scanNow: string;
    scanning: string;
    investigate: string;
    exportJson: string;
    exportCsv: string;
    exportPdf: string;
    clearHistory: string;
    consentRequired: string;
    grantConsent: string;
    revokeConsent: string;
    emptyStateTitle: string;
    emptyStateHint: string;
    noGuaranteeNotice: string;
    popupPreview: string;
    searchPlaceholder: string;
    add: string;
    remove: string;
    save: string;
    status: string;
    confidence: string;
    source: string;
    timestamp: string;
    recommendedAction: string;
  };
  sections: {
    controlCenterSubtitle: string;
    webIntelligenceSubtitle: string;
    forensicsSubtitle: string;
    downloadGuardSubtitle: string;
    privacyShieldSubtitle: string;
    extensionAuditorSubtitle: string;
    radarSubtitle: string;
    aiSubtitle: string;
    socSubtitle: string;
    archiveSubtitle: string;
    settingsSubtitle: string;
    developerGithubSubtitle: string;
  };
}

export const TRANSLATIONS: Record<AppLanguage, TranslationBundle> = {
  en: {
    brandName: 'SENTINEL X',
    tagline: 'DETECT. ANALYZE. PROTECT.',
    developer: 'SamAbdennourTECH',
    nav: {
      control_center: 'Control Center',
      web_intelligence: 'Web Intelligence',
      url_forensics: 'URL Forensics',
      download_guard: 'Download Guard',
      privacy_shield: 'Privacy Shield',
      extension_auditor: 'Extension Auditor',
      global_threat_radar: 'Global Threat Radar',
      sentinel_ai: 'Sentinel AI',
      soc_command_center: 'SOC Command Center',
      security_archive: 'Security Archive',
      settings: 'Settings',
      developer_github: 'Developer & GitHub',
    },
    riskLevels: {
      SAFE_SIGNALS: 'Safe Signals (No Known Indicators)',
      LOW_RISK: 'Low Risk',
      MEDIUM_RISK: 'Medium Risk',
      HIGH_RISK: 'High Risk',
      CRITICAL_RISK: 'Critical Risk',
    },
    scanStatuses: {
      NO_KNOWN_THREAT: 'No Known Threat Detected',
      VERIFIED_MALICIOUS: 'Verified Malicious Indicator',
      INCONCLUSIVE: 'Inconclusive Scan',
      UNAVAILABLE: 'Scan Unavailable',
    },
    common: {
      scanNow: 'Analyze Target',
      scanning: 'Analyzing...',
      investigate: 'Open in Forensics Lab',
      exportJson: 'Export JSON',
      exportCsv: 'Export CSV',
      exportPdf: 'Export PDF Report',
      clearHistory: 'Clear Local History',
      consentRequired: 'Explicit Consent Required',
      grantConsent: 'Enable With Consent',
      revokeConsent: 'Revoke Consent',
      emptyStateTitle: 'No recorded telemetry yet',
      emptyStateHint: 'Run a real scan or inspect a target to populate verified security records.',
      noGuaranteeNotice: 'Absence of known threat indicators does not guarantee absolute safety.',
      popupPreview: 'Extension Popup',
      searchPlaceholder: 'Filter by domain, URL, or indicator...',
      add: 'Add',
      remove: 'Remove',
      save: 'Save',
      status: 'Status',
      confidence: 'Confidence',
      source: 'Detection Source',
      timestamp: 'Timestamp',
      recommendedAction: 'Recommended Action',
    },
    sections: {
      controlCenterSubtitle: 'Real-time protection posture, live scan summaries, and defensive controls.',
      webIntelligenceSubtitle: 'URL normalization, IDN/Punycode inspection, lookalike checks, and website DOM signals.',
      forensicsSubtitle: 'Deep URL investigation, SSRF-safe redirect chain tracing, TLS, DNS/RDAP, and forensic reporting.',
      downloadGuardSubtitle: 'Local SHA-256 hashing, double-extension detection, and consent-gated file reputation checks.',
      privacyShieldSubtitle: 'Disconnect-aligned tracker classification, third-party request telemetry, and blocking policies.',
      extensionAuditorSubtitle: 'Browser-permitted extension permission auditing, broad host access analysis, and manifest review.',
      radarSubtitle: 'Public cyber threat indicator map with strict geographic precision labeling and source attribution.',
      aiSubtitle: 'Prompt-injection hardened security assistant powered by verified scanner evidence.',
      socSubtitle: 'Security Operations Center event triage, analytics, notification center, and local audit trail.',
      archiveSubtitle: 'IndexedDB-backed scan history, download logs, privacy reports, and blocked/whitelisted domains.',
      settingsSubtitle: 'Protection modules, sensitivity, privacy consent, localization, and provider health.',
      developerGithubSubtitle: 'Creator profile, live GitHub repository integration, architecture stack, and Manifest V3 transparency.',
    },
  },
  fr: {
    brandName: 'SENTINEL X',
    tagline: 'DÉTECTER. ANALYSER. PROTÉGER.',
    developer: 'SamAbdennourTECH',
    nav: {
      control_center: 'Centre de Contrôle',
      web_intelligence: 'Intelligence Web',
      url_forensics: 'Analyse Forensique',
      download_guard: 'Garde Téléchargements',
      privacy_shield: 'Bouclier Vie Privée',
      extension_auditor: 'Auditeur Extensions',
      global_threat_radar: 'Radar Mondial',
      sentinel_ai: 'Sentinel IA',
      soc_command_center: 'Centre SOC',
      security_archive: 'Archives Sécurité',
      settings: 'Paramètres',
      developer_github: 'Développeur & GitHub',
    },
    riskLevels: {
      SAFE_SIGNALS: 'Signaux Sûrs (Aucun Indicateur Connu)',
      LOW_RISK: 'Risque Faible',
      MEDIUM_RISK: 'Risque Moyen',
      HIGH_RISK: 'Risque Élevé',
      CRITICAL_RISK: 'Risque Critique',
    },
    scanStatuses: {
      NO_KNOWN_THREAT: 'Aucune Menace Connue Détectée',
      VERIFIED_MALICIOUS: 'Indicateur Malveillant Vérifié',
      INCONCLUSIVE: 'Analyse Non Concluante',
      UNAVAILABLE: 'Analyse Indisponible',
    },
    common: {
      scanNow: 'Analyser la Cible',
      scanning: 'Analyse en cours...',
      investigate: 'Ouvrir en Forensique',
      exportJson: 'Exporter JSON',
      exportCsv: 'Exporter CSV',
      exportPdf: 'Exporter PDF',
      clearHistory: 'Effacer Historique Local',
      consentRequired: 'Consentement Explicite Requis',
      grantConsent: 'Activer avec Consentement',
      revokeConsent: 'Révoquer le Consentement',
      emptyStateTitle: 'Aucune télémétrie enregistrée',
      emptyStateHint: 'Lancez une analyse réelle pour enregistrer des résultats vérifiés.',
      noGuaranteeNotice: "L'absence d'indicateur connu ne garantit pas une sécurité absolue.",
      popupPreview: 'Popup Extension',
      searchPlaceholder: 'Filtrer par domaine, URL ou indicateur...',
      add: 'Ajouter',
      remove: 'Retirer',
      save: 'Enregistrer',
      status: 'Statut',
      confidence: 'Confiance',
      source: 'Source de Détection',
      timestamp: 'Horodatage',
      recommendedAction: 'Action Recommandée',
    },
    sections: {
      controlCenterSubtitle: 'Posture de protection en temps réel, résumés d’analyse et contrôles défensifs.',
      webIntelligenceSubtitle: 'Normalisation URL, inspection IDN/Punycode, détection de domaines sosies et signaux DOM.',
      forensicsSubtitle: 'Investigation URL approfondie, traçage de redirections sécurisé, TLS, DNS/RDAP et rapports PDF.',
      downloadGuardSubtitle: 'Hachage SHA-256 local, détection de doubles extensions et vérification de réputation consentie.',
      privacyShieldSubtitle: 'Classification des traceurs Disconnect, requêtes tierces et politiques de blocage.',
      extensionAuditorSubtitle: 'Audit des permissions d’extensions autorisé par le navigateur, accès hôtes larges et analyse de manifeste.',
      radarSubtitle: 'Carte des indicateurs publics avec précision géographique explicite et attribution des sources.',
      aiSubtitle: 'Assistant cybersécurité protégé contre l’injection de prompt, basé sur les preuves du scanner.',
      socSubtitle: 'Triage des événements SOC, analytique réelle, notifications et piste d’audit locale.',
      archiveSubtitle: 'Historique IndexedDB des analyses, téléchargements, confidentialité et listes de domaines.',
      settingsSubtitle: 'Modules de protection, sensibilité, consentement, langues et état des fournisseurs.',
      developerGithubSubtitle: 'Profil du créateur, dépôt GitHub en direct, architecture logicielle et transparence Manifest V3.',
    },
  },
  ar: {
    brandName: 'SENTINEL X',
    tagline: 'اكتشف. حلّل. احمِ.',
    developer: 'SamAbdennourTECH',
    nav: {
      control_center: 'مركز التحكم',
      web_intelligence: 'استخبارات الويب',
      url_forensics: 'مختبر التحقيق الرقمي',
      download_guard: 'حماية التنزيلات',
      privacy_shield: 'درع الخصوصية',
      extension_auditor: 'مدقق الإضافات',
      global_threat_radar: 'رادار التهديدات العالمي',
      sentinel_ai: 'المساعد الذكي Sentinel',
      soc_command_center: 'مركز عمليات SOC',
      security_archive: 'الأرشيف الأمني',
      settings: 'الإعدادات',
      developer_github: 'المطور و GitHub',
    },
    riskLevels: {
      SAFE_SIGNALS: 'مؤشرات آمنة (لا توجد مؤشرات معروفة)',
      LOW_RISK: 'خطر منخفض',
      MEDIUM_RISK: 'خطر متوسط',
      HIGH_RISK: 'خطر مرتفع',
      CRITICAL_RISK: 'خطر حرج',
    },
    scanStatuses: {
      NO_KNOWN_THREAT: 'لم يتم رصد تهديد معروف',
      VERIFIED_MALICIOUS: 'مؤشر خبيث مؤكد',
      INCONCLUSIVE: 'فحص غير حاسم',
      UNAVAILABLE: 'الفحص غير متاح',
    },
    common: {
      scanNow: 'تحليل الهدف',
      scanning: 'جارٍ التحليل...',
      investigate: 'فتح في مختبر التحقيق',
      exportJson: 'تصدير JSON',
      exportCsv: 'تصدير CSV',
      exportPdf: 'تصدير تقرير PDF',
      clearHistory: 'مسح السجل المحلي',
      consentRequired: 'مطلوب موافقة صريحة',
      grantConsent: 'تفعيل بموافقة',
      revokeConsent: 'سحب الموافقة',
      emptyStateTitle: 'لا توجد بيانات مسجلة بعد',
      emptyStateHint: 'قم بإجراء فحص فعلي لعرض السجلات الأمنية الموثقة.',
      noGuaranteeNotice: 'غياب المؤشرات المعروفة لا يعني ضماناً مطلقاً للسلامة بنسبة 100%.',
      popupPreview: 'معاينة الإضافة',
      searchPlaceholder: 'تصفية حسب النطاق أو الرابط أو المؤشر...',
      add: 'إضافة',
      remove: 'إزالة',
      save: 'حفظ',
      status: 'الحالة',
      confidence: 'نسبة الثقة',
      source: 'مصدر الاكتشاف',
      timestamp: 'الطابع الزمني',
      recommendedAction: 'الإجراء الموصى به',
    },
    sections: {
      controlCenterSubtitle: 'وضعية الحماية الفورية وملخصات الفحص والضوابط الدفاعية.',
      webIntelligenceSubtitle: 'توحيد الروابط، فحص IDN وPunycode، كشف النطاقات المنتحلة وإشارات الصفحات.',
      forensicsSubtitle: 'تحقيق متعمق للروابط، تتبع التحويلات بأمان، فحص TLS وDNS/RDAP وتقارير PDF.',
      downloadGuardSubtitle: 'حساب SHA-256 محلياً، كشف الامتدادات المزدوجة وفحص السمعة بموافقة المستخدم.',
      privacyShieldSubtitle: 'تصنيف المتتبعات وفق قوائم Disconnect ومراقبة طلبات الطرف الثالث.',
      extensionAuditorSubtitle: 'تدقيق أذونات الإضافات ضمن صلاحيات المتصفح، كشف الوصول الواسع للنطاقات وفحص ملفات Manifest.',
      radarSubtitle: 'خريطة مؤشرات التهديد العالمية مع توضيح دقة الموقع الجغرافي ونسب المصادر.',
      aiSubtitle: 'مساعد أمني محصن ضد حقن الأوامر يعتمد على نتائج الفحص الفعلية.',
      socSubtitle: 'إدارة حوادث مركز العمليات الأمنية، الإحصاءات الفعلية، التنبيهات وسجل التدقيق.',
      archiveSubtitle: 'سجل IndexedDB للفحوصات والتنزيلات وتقارير الخصوصية والنطاقات المحظورة.',
      settingsSubtitle: 'إعدادات الحماية، الحساسية، موافقات الخصوصية، اللغة وحالة المزودين.',
      developerGithubSubtitle: 'ملف المطور SamAbdennourTECH، ربط مستودع GitHub الحي، المعمارية التقنية وشفافية أذونات الإضافة.',
    },
  },
};
