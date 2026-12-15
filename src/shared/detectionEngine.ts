export type ThreatChannel = 'email' | 'sms' | 'url' | 'attachment' | 'qnx_event';
export type ThreatVerdict = 'safe' | 'suspicious' | 'malicious';
export type ThreatSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface DetectionIndicator {
  id: string;
  category:
    | 'phishing'
    | 'impersonation'
    | 'url_structure'
    | 'credential_harvest'
    | 'urgency_coercion'
    | 'file_signature'
    | 'macro_script'
    | 'entropy_obfuscation'
    | 'blocklist'
    | 'qnx_anomaly';
  title: string;
  detail: string;
  weight: number;
}

export interface OfflineExplanation {
  plainEnglishSummary: string;
  whySuspicious: string[];
  potentialConsequences: string[];
  protectionSteps: string[];
  severityJustification: string;
  source: 'local_rule_engine' | 'gemini_ai';
}

export interface StaticFileMetadata {
  filename: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  magicBytesHex: string;
  detectedFileType: string;
  entropy: number;
}

export interface ThreatAnalysisResult {
  channel: ThreatChannel;
  targetLabel: string;
  rawExcerpt: string;
  verdict: ThreatVerdict;
  severity: ThreatSeverity;
  riskScore: number;
  indicators: DetectionIndicator[];
  extractedUrls: string[];
  offlineExplanation: OfflineExplanation;
  fileMetadata?: StaticFileMetadata;
  recommendedAutomatedActions: string[];
}

export interface EmailScanInput {
  sender: string;
  replyTo?: string;
  subject: string;
  body: string;
  blockedUrlPatterns?: string[];
}

export interface SmsScanInput {
  sender: string;
  message: string;
  blockedUrlPatterns?: string[];
}

export interface UrlScanInput {
  url: string;
  blockedUrlPatterns?: string[];
}

export interface AttachmentScanInput {
  filename: string;
  mimeType: string;
  bytes: Uint8Array;
  sha256: string;
}

const PROTECTED_BRANDS: Array<{ brand: string; officialDomains: string[] }> = [
  { brand: 'paypal', officialDomains: ['paypal.com'] },
  { brand: 'microsoft', officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'] },
  { brand: 'apple', officialDomains: ['apple.com', 'icloud.com'] },
  { brand: 'amazon', officialDomains: ['amazon.com', 'aws.amazon.com'] },
  { brand: 'google', officialDomains: ['google.com', 'accounts.google.com', 'gmail.com'] },
  { brand: 'chase', officialDomains: ['chase.com', 'jpmorgan.com'] },
  { brand: 'bank of america', officialDomains: ['bankofamerica.com'] },
  { brand: 'wells fargo', officialDomains: ['wellsfargo.com'] },
  { brand: 'netflix', officialDomains: ['netflix.com'] },
  { brand: 'dhl', officialDomains: ['dhl.com'] },
  { brand: 'fedex', officialDomains: ['fedex.com'] },
  { brand: 'usps', officialDomains: ['usps.com'] },
  { brand: 'ups', officialDomains: ['ups.com'] },
  { brand: 'docusign', officialDomains: ['docusign.com', 'docusign.net'] },
  { brand: 'dropbox', officialDomains: ['dropbox.com'] },
  { brand: 'irs', officialDomains: ['irs.gov'] },
  { brand: 'github', officialDomains: ['github.com'] },
  { brand: 'okta', officialDomains: ['okta.com'] },
  { brand: 'stripe', officialDomains: ['stripe.com'] },
];

const SUSPICIOUS_TLDS = new Set([
  'xyz',
  'top',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'zip',
  'mov',
  'click',
  'loan',
  'work',
  'support',
  'icu',
  'buzz',
  'rest',
  'cyou',
  'cam',
  'info',
  'cc',
]);

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'rb.gy',
  'is.gd',
  'cutt.ly',
  'ow.ly',
  'goo.gl',
  'shorturl.at',
  'tiny.cc',
  'rebrand.ly',
]);

const FREE_WEBMAIL_DOMAINS = new Set([
  'gmail.com',
  'yahoo.com',
  'hotmail.com',
  'outlook.com',
  'protonmail.com',
  'aol.com',
  'mail.com',
  'yandex.com',
]);

const DANGEROUS_EXTENSIONS = new Set([
  'exe',
  'dll',
  'scr',
  'bat',
  'cmd',
  'ps1',
  'vbs',
  'vbe',
  'js',
  'jse',
  'hta',
  'msi',
  'iso',
  'img',
  'lnk',
  'pif',
  'com',
  'jar',
  'sh',
  'elf',
]);

const MACRO_ENABLED_EXTENSIONS = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'xlam']);

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp: number[] = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[n];
}

function getBaseDomain(host: string): string {
  const clean = host.toLowerCase().replace(/^www\./, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  // Handle common two-part public suffixes
  const lastTwo = parts.slice(-2).join('.');
  if (['co.uk', 'com.au', 'co.jp', 'com.sg', 'co.in', 'gov.uk'].includes(lastTwo)) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function domainMatchesOfficial(host: string, officialDomains: string[]): boolean {
  const normalized = host.toLowerCase();
  return officialDomains.some((d) => normalized === d || normalized.endsWith(`.${d}`));
}

export function extractUrlsFromText(text: string): string[] {
  const regex = /(?:https?:\/\/|www\.)[^\s<>"{}|\\^`[\]]+/gi;
  const matches = text.match(regex) ?? [];
  const unique = new Set<string>();
  for (const m of matches) {
    const cleaned = m.replace(/[.,);:!?]+$/, '');
    unique.add(cleaned.startsWith('www.') ? `https://${cleaned}` : cleaned);
  }
  return Array.from(unique);
}

export function calculateShannonEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    counts[bytes[i]]++;
  }
  let entropy = 0;
  const len = bytes.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] > 0) {
      const p = counts[i] / len;
      entropy -= p * Math.log2(p);
    }
  }
  return Math.round(entropy * 1000) / 1000;
}

function bytesToHex(bytes: Uint8Array, limit = 16): string {
  const slice = bytes.slice(0, limit);
  return Array.from(slice)
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join('');
}

function detectMagicFileType(bytes: Uint8Array): { type: string; family: string } {
  const hex = bytesToHex(bytes, 12);
  if (hex.startsWith('4D5A')) return { type: 'Windows PE Executable (MZ)', family: 'executable' };
  if (hex.startsWith('7F454C46')) return { type: 'ELF Binary (Linux/QNX/POSIX)', family: 'executable' };
  if (hex.startsWith('CAFEBABE') || hex.startsWith('FEEDFACE') || hex.startsWith('FEEDFACF') || hex.startsWith('CFFAEDFE')) {
    return { type: 'Mach-O / Java Class Binary', family: 'executable' };
  }
  if (hex.startsWith('25504446')) return { type: 'PDF Document', family: 'pdf' };
  if (hex.startsWith('504B0304')) return { type: 'ZIP / Office Open XML Archive', family: 'archive_or_office' };
  if (hex.startsWith('D0CF11E0A1B11AE1')) return { type: 'Legacy MS Office OLE2 Compound Document', family: 'office_ole2' };
  if (hex.startsWith('89504E470D0A1A0A')) return { type: 'PNG Image', family: 'image' };
  if (hex.startsWith('FFD8FF')) return { type: 'JPEG Image', family: 'image' };
  if (hex.startsWith('47494638')) return { type: 'GIF Image', family: 'image' };
  if (hex.startsWith('2321')) return { type: 'POSIX Shell / Script (#!)', family: 'script' };
  if (hex.startsWith('3C3F786D6C') || hex.startsWith('3C68746D6C') || hex.startsWith('3C21444F4354595045')) {
    return { type: 'HTML / XML Markup', family: 'markup' };
  }
  // Check printable ASCII
  let printable = 0;
  const sampleLen = Math.min(bytes.length, 256);
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i];
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)) printable++;
  }
  if (sampleLen > 0 && printable / sampleLen > 0.92) {
    return { type: 'Plain Text / Script', family: 'text' };
  }
  return { type: 'Unknown Binary Format', family: 'binary' };
}

function classifyScore(riskScore: number): { verdict: ThreatVerdict; severity: ThreatSeverity } {
  const clamped = Math.max(0, Math.min(100, Math.round(riskScore)));
  if (clamped >= 70) return { verdict: 'malicious', severity: clamped >= 85 ? 'critical' : 'high' };
  if (clamped >= 35) return { verdict: 'suspicious', severity: clamped >= 55 ? 'high' : 'medium' };
  return { verdict: 'safe', severity: 'low' };
}

function buildOfflineExplanation(
  channel: ThreatChannel,
  verdict: ThreatVerdict,
  severity: ThreatSeverity,
  riskScore: number,
  indicators: DetectionIndicator[],
): OfflineExplanation {
  const channelNames: Record<ThreatChannel, string> = {
    email: 'email message',
    sms: 'SMS / text message',
    url: 'web link (URL)',
    attachment: 'uploaded attachment',
    qnx_event: 'QNX 8.0 system event',
  };

  if (verdict === 'safe') {
    return {
      plainEnglishSummary: `This ${channelNames[channel]} did not trigger high-risk threat rules in the local detection engine (risk score ${riskScore}/100).`,
      whySuspicious:
        indicators.length > 0
          ? indicators.map((i) => `${i.title}: ${i.detail}`)
          : ['No phishing patterns, suspicious URL anomalies, or dangerous file signatures were found.'],
      potentialConsequences: [
        'Low immediate risk based on static checks, though newly crafted social engineering may still require human judgment.',
      ],
      protectionSteps: [
        'Confirm you were expecting this communication or file before sharing sensitive data.',
        'Keep multi-factor authentication (MFA) enabled on all work and personal accounts.',
        'If anything feels unusual, verify with the sender through an independent phone number or official portal.',
      ],
      severityJustification: `Scored ${riskScore}/100 (${severity.toUpperCase()}) with no high-confidence malicious indicators.`,
      source: 'local_rule_engine',
    };
  }

  const consequencesByChannel: Record<ThreatChannel, string[]> = {
    email: [
      'Entering credentials on linked pages could give attackers direct access to your email, bank, or corporate account.',
      'Replying or transferring funds could result in financial loss or business email compromise (BEC).',
    ],
    sms: [
      'Tapping the link could open a spoofed sign-in page designed to steal passwords, payment cards, or one-time passcodes.',
      'Sharing a verification code allows attackers to take over your account immediately.',
    ],
    url: [
      'Visiting this link could expose you to credential harvesting, drive-by malware downloads, or session hijacking.',
      'Domain lookalikes are frequently used to mimic trusted sign-in screens.',
    ],
    attachment: [
      'Opening or executing this file could run hidden scripts, macros, or binary payloads on your device.',
      'Disguised executables can install ransomware or steal saved browser credentials.',
    ],
    qnx_event: [
      'Unauthorized process escalation or policy violations on an embedded QNX RTOS target can compromise safety-critical subsystems.',
      'Unapproved binaries or IPC flooding may degrade deterministic real-time scheduling.',
    ],
  };

  const stepsByChannel: Record<ThreatChannel, string[]> = {
    email: [
      'Do not click links, download attachments, or reply to this email.',
      'Navigate directly to the organization’s official website by typing the address manually if you want to check your account.',
      'Report the email to your security administrator and mark it as phishing in your mail client.',
    ],
    sms: [
      'Do not tap any links or reply with verification codes or personal details.',
      'Contact your bank, carrier, or delivery provider using the official number on their website or the back of your card.',
      'Block the sender number and delete the message after logging the incident.',
    ],
    url: [
      'Do not open this link or enter any username, password, or payment information.',
      'If you already clicked the link and typed a password, change that password immediately and enable MFA.',
      'Keep this domain in your organization blocklist until reviewed by an administrator.',
    ],
    attachment: [
      'Do not open, extract, or run this file on any workstation.',
      'Keep the file isolated in Cyber Clarity quarantine while an administrator reviews the SHA-256 hash.',
      'If the file was already opened, disconnect the device from the network and alert IT security immediately.',
    ],
    qnx_event: [
      'Inspect the affected QNX node’s slog2 logs and security policy (secpol) bindings.',
      'Verify binary signatures and read-only partition integrity before re-enabling external interfaces.',
      'Do not terminate core resource managers remotely; follow controlled embedded maintenance procedures.',
    ],
  };

  return {
    plainEnglishSummary: `This ${channelNames[channel]} is classified as ${verdict.toUpperCase()} (${severity} severity, score ${riskScore}/100) based on ${indicators.length} security indicator${indicators.length === 1 ? '' : 's'}.`,
    whySuspicious: indicators.map((i) => `${i.title}: ${i.detail}`),
    potentialConsequences: consequencesByChannel[channel],
    protectionSteps: stepsByChannel[channel],
    severityJustification: `Aggregate risk score ${riskScore}/100 triggered ${severity.toUpperCase()} severity (${verdict}).`,
    source: 'local_rule_engine',
  };
}

export function analyzeUrl(input: UrlScanInput): ThreatAnalysisResult {
  const raw = input.url.trim();
  const indicators: DetectionIndicator[] = [];
  let score = 0;

  const addIndicator = (ind: DetectionIndicator) => {
    if (!indicators.some((existing) => existing.id === ind.id)) {
      indicators.push(ind);
      score += ind.weight;
    }
  };

  // Check organization blocklist first
  const lowerRaw = raw.toLowerCase();
  for (const pattern of input.blockedUrlPatterns ?? []) {
    const cleanPattern = pattern.trim().toLowerCase();
    if (cleanPattern && lowerRaw.includes(cleanPattern)) {
      addIndicator({
        id: 'url_org_blocklist',
        category: 'blocklist',
        title: 'Organization Blocklist Match',
        detail: `URL matches an active organization-blocked pattern ("${pattern}").`,
        weight: 60,
      });
      break;
    }
  }

  let parsed: URL | null = null;
  try {
    const candidate = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`;
    parsed = new URL(candidate);
  } catch {
    addIndicator({
      id: 'url_malformed',
      category: 'url_structure',
      title: 'Malformed or Obfuscated URL',
      detail: 'The URL could not be safely parsed as a standard web address.',
      weight: 45,
    });
  }

  if (parsed) {
    const host = parsed.hostname.toLowerCase();
    const fullPath = `${parsed.pathname}${parsed.search}`.toLowerCase();
    const baseDomain = getBaseDomain(host);
    const tld = host.split('.').pop() ?? '';

    if (parsed.protocol === 'javascript:' || parsed.protocol === 'data:') {
      addIndicator({
        id: 'url_dangerous_scheme',
        category: 'url_structure',
        title: 'Executable URI Scheme',
        detail: `Uses unsafe "${parsed.protocol}" scheme capable of running inline code.`,
        weight: 85,
      });
    }

    if (raw.includes('@')) {
      addIndicator({
        id: 'url_at_symbol',
        category: 'url_structure',
        title: 'Credential Masking ("@" Symbol)',
        detail: 'Contains "@" in the URL authority section, a classic trick to disguise the real destination host.',
        weight: 50,
      });
    }

    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || host.startsWith('[')) {
      addIndicator({
        id: 'url_ip_literal',
        category: 'url_structure',
        title: 'Direct IP Address Host',
        detail: `Links directly to raw IP "${host}" instead of a registered domain name.`,
        weight: 45,
      });
    }

    if (host.includes('xn--')) {
      addIndicator({
        id: 'url_punycode',
        category: 'impersonation',
        title: 'Punycode / IDN Homograph Domain',
        detail: `Host "${host}" uses Punycode encoding, often used to visually mimic trusted characters.`,
        weight: 50,
      });
    }

    if (URL_SHORTENERS.has(host) || URL_SHORTENERS.has(baseDomain)) {
      addIndicator({
        id: 'url_shortener',
        category: 'url_structure',
        title: 'URL Shortener Hides Final Destination',
        detail: `Uses link shortener "${host}", masking where the link actually redirects.`,
        weight: 28,
      });
    }

    if (SUSPICIOUS_TLDS.has(tld)) {
      addIndicator({
        id: 'url_suspicious_tld',
        category: 'url_structure',
        title: 'High-Abuse Top-Level Domain',
        detail: `Domain uses ".${tld}", a TLD statistically over-represented in phishing campaigns.`,
        weight: 25,
      });
    }

    const labels = host.split('.').filter(Boolean);
    if (labels.length >= 4) {
      addIndicator({
        id: 'url_excessive_subdomains',
        category: 'url_structure',
        title: 'Excessive Subdomain Nesting',
        detail: `Host "${host}" chains ${labels.length} domain labels to push the real domain out of sight.`,
        weight: 24,
      });
    }

    if (host.split('-').length - 1 >= 3) {
      addIndicator({
        id: 'url_hyphen_stuffing',
        category: 'url_structure',
        title: 'Hyphen-Stuffed Domain',
        detail: `Host "${host}" contains multiple hyphens typical of auto-generated phishing domains.`,
        weight: 22,
      });
    }

    // Brand impersonation or typosquatting in hostname
    const baseLabel = baseDomain.split('.')[0] ?? '';
    for (const entry of PROTECTED_BRANDS) {
      if (domainMatchesOfficial(host, entry.officialDomains)) {
        break;
      }
      const brandToken = entry.brand.replace(/\s+/g, '');
      const officialRoot = entry.officialDomains[0].split('.')[0];
      if (host.includes(brandToken) && !domainMatchesOfficial(host, entry.officialDomains)) {
        addIndicator({
          id: `url_brand_spoof_${brandToken}`,
          category: 'impersonation',
          title: `Brand Impersonation (${entry.brand})`,
          detail: `Host "${host}" embeds "${entry.brand}" but is not an official ${entry.officialDomains[0]} domain.`,
          weight: 50,
        });
        break;
      }
      if (
        officialRoot.length >= 5 &&
        baseLabel.length >= 4 &&
        baseLabel !== officialRoot &&
        levenshtein(baseLabel, officialRoot) <= 2 &&
        Math.abs(baseLabel.length - officialRoot.length) <= 2
      ) {
        addIndicator({
          id: `url_typosquat_${officialRoot}`,
          category: 'impersonation',
          title: `Lookalike Typosquatting Domain`,
          detail: `Domain "${baseDomain}" is within 1–2 edits of official domain "${entry.officialDomains[0]}".`,
          weight: 48,
        });
        break;
      }
    }

    const credentialPathRegex =
      /(login|signin|sign-in|verify|verification|account-update|secure-auth|password|reset|confirm-identity|wallet|billing|webscr|kba|mfa-check|unlock)/i;
    if (credentialPathRegex.test(fullPath)) {
      const isOfficialBrand = PROTECTED_BRANDS.some((b) => domainMatchesOfficial(host, b.officialDomains));
      if (!isOfficialBrand) {
        addIndicator({
          id: 'url_credential_path',
          category: 'credential_harvest',
          title: 'Credential or Verification Path Keywords',
          detail: 'URL path requests login, verification, billing, or password recovery on an unverified host.',
          weight: 26,
        });
      }
    }

    if (parsed.protocol === 'http:' && (credentialPathRegex.test(fullPath) || score >= 20)) {
      addIndicator({
        id: 'url_unencrypted_http',
        category: 'url_structure',
        title: 'Unencrypted HTTP Transport',
        detail: 'Sensitive or suspicious URL lacks HTTPS encryption.',
        weight: 18,
      });
    }

    if (raw.length > 110) {
      addIndicator({
        id: 'url_excessive_length',
        category: 'url_structure',
        title: 'Unusually Long URL',
        detail: `URL length (${raw.length} characters) may conceal redirect or tracking payloads.`,
        weight: 12,
      });
    }
  }

  const riskScore = Math.min(100, Math.round(score));
  const { verdict, severity } = classifyScore(riskScore);

  const recommendedAutomatedActions: string[] = [];
  if (verdict === 'malicious') {
    recommendedAutomatedActions.push('Add domain/URL pattern to Organization Blocklist');
    recommendedAutomatedActions.push('Create security incident and notify administrators');
  } else if (verdict === 'suspicious') {
    recommendedAutomatedActions.push('Flag URL for administrator review');
    recommendedAutomatedActions.push('Create security incident record');
  }

  return {
    channel: 'url',
    targetLabel: raw.slice(0, 120),
    rawExcerpt: raw.slice(0, 400),
    verdict,
    severity,
    riskScore,
    indicators,
    extractedUrls: [raw],
    offlineExplanation: buildOfflineExplanation('url', verdict, severity, riskScore, indicators),
    recommendedAutomatedActions,
  };
}

export function analyzeEmail(input: EmailScanInput): ThreatAnalysisResult {
  const sender = input.sender.trim();
  const replyTo = (input.replyTo ?? '').trim();
  const subject = input.subject.trim();
  const body = input.body.trim();
  const combined = `${subject}\n${body}`;
  const lowerCombined = combined.toLowerCase();
  const lowerSender = sender.toLowerCase();

  const indicators: DetectionIndicator[] = [];
  let score = 0;

  const addIndicator = (ind: DetectionIndicator) => {
    if (!indicators.some((existing) => existing.id === ind.id)) {
      indicators.push(ind);
      score += ind.weight;
    }
  };

  // Extract sender email domain
  const senderEmailMatch = lowerSender.match(/[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})/i);
  const senderDomain = senderEmailMatch ? senderEmailMatch[1].toLowerCase() : '';
  const senderBaseDomain = senderDomain ? getBaseDomain(senderDomain) : '';

  // Reply-To mismatch
  if (replyTo) {
    const replyMatch = replyTo.toLowerCase().match(/[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})/i);
    const replyDomain = replyMatch ? replyMatch[1].toLowerCase() : '';
    if (replyDomain && senderBaseDomain && getBaseDomain(replyDomain) !== senderBaseDomain) {
      addIndicator({
        id: 'email_reply_to_mismatch',
        category: 'impersonation',
        title: 'Reply-To Domain Mismatch',
        detail: `Sender domain ("${senderDomain}") differs from Reply-To domain ("${replyDomain}").`,
        weight: 34,
      });
    }
  }

  // Brand impersonation check: sender display name or subject mentions a protected brand, but sender domain is NOT official
  const senderAndSubject = `${lowerSender} ${subject.toLowerCase()}`;
  for (const entry of PROTECTED_BRANDS) {
    const brandRegex = new RegExp(`\\b${entry.brand.replace(/\s+/g, '\\s+')}\\b`, 'i');
    if (brandRegex.test(senderAndSubject) && senderDomain && !domainMatchesOfficial(senderDomain, entry.officialDomains)) {
      addIndicator({
        id: `email_brand_impersonation_${entry.brand}`,
        category: 'impersonation',
        title: `Impersonated Brand Sender (${entry.brand})`,
        detail: `Claims to represent "${entry.brand}" but originates from non-official domain "${senderDomain}".`,
        weight: 46,
      });
      break;
    }
  }

  // Executive / HR / Payroll BEC from free webmail
  if (
    senderBaseDomain &&
    FREE_WEBMAIL_DOMAINS.has(senderBaseDomain) &&
    /(ceo|cfo|president|executive|payroll|human resources|hr department|wire transfer|gift card|direct deposit)/i.test(
      `${sender} ${combined}`,
    )
  ) {
    addIndicator({
      id: 'email_bec_free_webmail',
      category: 'impersonation',
      title: 'Executive / Payroll Request from Free Webmail',
      detail: `Uses free email provider ("${senderBaseDomain}") for sensitive corporate or payment instructions.`,
      weight: 42,
    });
  }

  // Urgency & coercion cues
  const urgencyMatches = lowerCombined.match(
    /(urgent action required|immediately|within 24 hours|within 12 hours|account (?:will be |has been )?(?:suspended|locked|terminated|closed|restricted)|final warning|act now|unauthorized (?:login|transaction|activity)|failure to verify|legal action)/gi,
  );
  if (urgencyMatches && urgencyMatches.length > 0) {
    addIndicator({
      id: 'email_urgency',
      category: 'urgency_coercion',
      title: 'High-Pressure Urgency or Account Lock Threat',
      detail: `Contains coercive urgency phrasing ("${urgencyMatches[0]}") designed to rush victims past scrutiny.`,
      weight: urgencyMatches.length >= 2 ? 28 : 20,
    });
  }

  // Credential harvesting or financial wire/gift-card lures
  if (
    /(verify your (?:account|identity|password|credentials)|confirm your (?:bank|billing|payment|card|ssn)|update your payment|click (?:below|here) to (?:verify|login|sign in|restore|unlock)|enter your password|re-enter your credentials)/i.test(
      combined,
    )
  ) {
    addIndicator({
      id: 'email_credential_harvest',
      category: 'credential_harvest',
      title: 'Credential or Payment Harvesting Request',
      detail: 'Explicitly asks the recipient to verify credentials, passwords, or payment details via a link.',
      weight: 30,
    });
  }

  if (
    /(wire transfer|bank routing|purchase.*gift cards?|apple gift card|itunes card|send the codes|keep this confidential|do not discuss with anyone|bitcoin wallet|crypto transfer)/i.test(
      combined,
    )
  ) {
    addIndicator({
      id: 'email_bec_financial_lure',
      category: 'phishing',
      title: 'Business Email Compromise / Payment Lure',
      detail: 'Requests urgent wire transfer, gift card codes, or confidential financial transfer.',
      weight: 44,
    });
  }

  // Attachment / macro bait language
  if (/(enable macros|enable editing|enable content|open the attached invoice|password for the zip|decrypt the attached)/i.test(combined)) {
    addIndicator({
      id: 'email_macro_bait',
      category: 'macro_script',
      title: 'Malicious Attachment / Macro Social Engineering',
      detail: 'Encourages enabling macros or unlocking an attached archive — a primary malware delivery technique.',
      weight: 38,
    });
  }

  // Sender TLD check
  if (senderDomain) {
    const senderTld = senderDomain.split('.').pop() ?? '';
    if (SUSPICIOUS_TLDS.has(senderTld)) {
      addIndicator({
        id: 'email_suspicious_sender_tld',
        category: 'impersonation',
        title: 'Suspicious Sender TLD',
        detail: `Sender originates from high-abuse TLD ".${senderTld}" (${senderDomain}).`,
        weight: 22,
      });
    }
  }

  // Embedded URLs recursive analysis
  const extractedUrls = extractUrlsFromText(combined);
  let maxUrlScore = 0;
  let worstUrlResult: ThreatAnalysisResult | null = null;
  for (const url of extractedUrls.slice(0, 5)) {
    const res = analyzeUrl({ url, blockedUrlPatterns: input.blockedUrlPatterns });
    if (res.riskScore > maxUrlScore) {
      maxUrlScore = res.riskScore;
      worstUrlResult = res;
    }
  }

  if (worstUrlResult && maxUrlScore >= 35) {
    addIndicator({
      id: 'email_embedded_malicious_url',
      category: 'url_structure',
      title: 'Suspicious Embedded Link Detected',
      detail: `Embedded URL "${worstUrlResult.targetLabel}" scored ${maxUrlScore}/100 (${worstUrlResult.indicators
        .slice(0, 2)
        .map((i) => i.title)
        .join(', ')}).`,
      weight: Math.min(45, Math.round(maxUrlScore * 0.55)),
    });
  }

  // Benign trust reducer: official brand domain + no suspicious links + no BEC/macro bait
  const isOfficialTrustedSender =
    senderDomain !== '' &&
    PROTECTED_BRANDS.some((b) => domainMatchesOfficial(senderDomain, b.officialDomains)) &&
    maxUrlScore < 30 &&
    !indicators.some((i) => i.id === 'email_reply_to_mismatch' || i.id === 'email_bec_financial_lure');
  if (isOfficialTrustedSender && score > 0 && score <= 30) {
    score = Math.max(0, score - 15);
  }

  const riskScore = Math.min(100, Math.round(score));
  const { verdict, severity } = classifyScore(riskScore);

  const recommendedAutomatedActions: string[] = [];
  if (verdict !== 'safe') {
    recommendedAutomatedActions.push('Flag message as suspicious in user and organization feed');
    recommendedAutomatedActions.push('Create incident report and notify security administrators');
    if (worstUrlResult && worstUrlResult.riskScore >= 60) {
      recommendedAutomatedActions.push(`Block malicious URL pattern (${worstUrlResult.targetLabel})`);
    }
  }

  return {
    channel: 'email',
    targetLabel: `${subject || '(No Subject)'} — ${sender || 'Unknown Sender'}`.slice(0, 140),
    rawExcerpt: `From: ${sender}\nSubject: ${subject}\n\n${body}`.slice(0, 600),
    verdict,
    severity,
    riskScore,
    indicators,
    extractedUrls,
    offlineExplanation: buildOfflineExplanation('email', verdict, severity, riskScore, indicators),
    recommendedAutomatedActions,
  };
}

export function analyzeSms(input: SmsScanInput): ThreatAnalysisResult {
  const sender = input.sender.trim();
  const message = input.message.trim();
  const lowerMsg = message.toLowerCase();

  const indicators: DetectionIndicator[] = [];
  let score = 0;

  const addIndicator = (ind: DetectionIndicator) => {
    if (!indicators.some((existing) => existing.id === ind.id)) {
      indicators.push(ind);
      score += ind.weight;
    }
  };

  const extractedUrls = extractUrlsFromText(message);
  let maxUrlScore = 0;
  let worstUrlResult: ThreatAnalysisResult | null = null;
  for (const url of extractedUrls.slice(0, 4)) {
    const res = analyzeUrl({ url, blockedUrlPatterns: input.blockedUrlPatterns });
    if (res.riskScore > maxUrlScore) {
      maxUrlScore = res.riskScore;
      worstUrlResult = res;
    }
  }

  if (worstUrlResult && maxUrlScore >= 25) {
    addIndicator({
      id: 'sms_suspicious_link',
      category: 'url_structure',
      title: 'Suspicious Link in Text Message',
      detail: `Embedded link "${worstUrlResult.targetLabel}" scored ${maxUrlScore}/100.`,
      weight: Math.min(50, Math.round(maxUrlScore * 0.7)),
    });
  }

  // Delivery / Toll / Tax / Bank Smishing lures
  if (
    /(package|parcel|delivery|customs fee|usps|fedex|dhl|ups|unpaid toll|ez-?pass|fastrak|dmv|irs refund|tax rebate|bank alert|card locked|fraud alert)/i.test(
      lowerMsg,
    ) &&
    (extractedUrls.length > 0 || /(reply|call|confirm|pay|fee|click|tap|verify)/i.test(lowerMsg))
  ) {
    // Exclude clearly legitimate bank alerts with NO link and standard "Reply YES/NO" or "call number on back of card"
    const isSafeNoLinkAlert =
      extractedUrls.length === 0 &&
      /(back of your card|official app|do not share this code|never share)/i.test(lowerMsg) &&
      !/(send.*code|reply with.*code|share.*otp)/i.test(lowerMsg);

    if (!isSafeNoLinkAlert) {
      addIndicator({
        id: 'sms_lure_pattern',
        category: 'phishing',
        title: 'Common Smishing Lure (Delivery / Toll / Financial)',
        detail: 'Uses high-frequency SMS phishing themes (parcel fee, unpaid toll, or locked card) paired with an action link or payment prompt.',
        weight: 34,
      });
    }
  }

  // OTP / Verification code theft (exclude legitimate "do not share / never share" warnings)
  const hasProtectiveOtpWarning = /(do not|don't|never)\s+(?:share|give|forward|send).{0,25}(code|otp|pin|passcode)/i.test(
    lowerMsg,
  );
  if (
    !hasProtectiveOtpWarning &&
    /(reply with|send me|share|forward|read back|text back).{0,35}(code|otp|pin|passcode|6-digit|verification)/i.test(
      lowerMsg,
    )
  ) {
    addIndicator({
      id: 'sms_otp_theft',
      category: 'credential_harvest',
      title: 'One-Time Passcode (OTP) Interception Attempt',
      detail: 'Asks the recipient to send or share a verification code — legitimate services never ask you to forward OTPs.',
      weight: 55,
    });
  }

  // Prize / Lottery / Free Gift scam
  if (/(congratulations|you('ve| have) won|claim your (?:prize|reward|gift|refund)|selected for a \$)/i.test(lowerMsg)) {
    addIndicator({
      id: 'sms_prize_scam',
      category: 'phishing',
      title: 'Unsolicited Prize or Refund Lure',
      detail: 'Claims an unexpected prize, refund, or reward requiring immediate action.',
      weight: 36,
    });
  }

  // Urgency in SMS
  if (/(final notice|suspended|locked|expires in|within \d+ (?:hours|mins|minutes)|immediate action|avoid penalty|late fee)/i.test(lowerMsg)) {
    addIndicator({
      id: 'sms_urgency',
      category: 'urgency_coercion',
      title: 'Urgent Deadline or Penalty Threat',
      detail: 'Applies short deadlines or legal/penalty threats to force quick tapping.',
      weight: 22,
    });
  }

  // Check if message has legitimate protective OTP disclaimer and NO URLs
  if (
    extractedUrls.length === 0 &&
    /(never share|do not share|will never ask for this code)/i.test(lowerMsg) &&
    !indicators.some((i) => i.id === 'sms_otp_theft')
  ) {
    score = Math.max(0, score - 25);
  }

  const riskScore = Math.min(100, Math.round(score));
  const { verdict, severity } = classifyScore(riskScore);

  const recommendedAutomatedActions: string[] = [];
  if (verdict !== 'safe') {
    recommendedAutomatedActions.push('Flag SMS message as smishing threat');
    recommendedAutomatedActions.push('Create incident report and notify security administrators');
    if (worstUrlResult && worstUrlResult.riskScore >= 55) {
      recommendedAutomatedActions.push(`Block malicious URL pattern (${worstUrlResult.targetLabel})`);
    }
  }

  return {
    channel: 'sms',
    targetLabel: `SMS from ${sender || 'Unknown Number'}`.slice(0, 120),
    rawExcerpt: `Sender: ${sender || 'Unknown'}\nMessage: ${message}`.slice(0, 500),
    verdict,
    severity,
    riskScore,
    indicators,
    extractedUrls,
    offlineExplanation: buildOfflineExplanation('sms', verdict, severity, riskScore, indicators),
    recommendedAutomatedActions,
  };
}

export function analyzeAttachment(input: AttachmentScanInput): ThreatAnalysisResult {
  const filename = input.filename.trim() || 'unnamed_file';
  const lowerName = filename.toLowerCase();
  const bytes = input.bytes;
  const entropy = calculateShannonEntropy(bytes);
  const magicHex = bytesToHex(bytes, 12);
  const detectedMagic = detectMagicFileType(bytes);

  const indicators: DetectionIndicator[] = [];
  let score = 0;

  const addIndicator = (ind: DetectionIndicator) => {
    if (!indicators.some((existing) => existing.id === ind.id)) {
      indicators.push(ind);
      score += ind.weight;
    }
  };

  const nameParts = lowerName.split('.').filter(Boolean);
  const ext = nameParts.length > 1 ? nameParts[nameParts.length - 1] : '';
  const prevExt = nameParts.length > 2 ? nameParts[nameParts.length - 2] : '';

  // Double extension masquerading (e.g. invoice.pdf.exe, report.docx.js)
  const decoyExts = new Set(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'txt', 'jpg', 'png', 'csv', 'zip']);
  if (prevExt && decoyExts.has(prevExt) && (DANGEROUS_EXTENSIONS.has(ext) || MACRO_ENABLED_EXTENSIONS.has(ext))) {
    addIndicator({
      id: 'file_double_extension',
      category: 'file_signature',
      title: 'Double Extension Masquerading',
      detail: `Filename "${filename}" disguises an executable/script (.${ext}) behind a harmless document extension (.${prevExt}).`,
      weight: 55,
    });
  }

  if (DANGEROUS_EXTENSIONS.has(ext)) {
    addIndicator({
      id: 'file_dangerous_extension',
      category: 'file_signature',
      title: `High-Risk Executable or Script Extension (.${ext})`,
      detail: `Files with ".${ext}" can run native code or system commands directly.`,
      weight: 48,
    });
  } else if (MACRO_ENABLED_EXTENSIONS.has(ext)) {
    addIndicator({
      id: 'file_macro_extension',
      category: 'macro_script',
      title: `Macro-Enabled Office Format (.${ext})`,
      detail: `Office format ".${ext}" supports embedded VBA macros frequently exploited for initial access.`,
      weight: 34,
    });
  }

  // Magic byte vs declared extension mismatch
  if (ext === 'pdf' && detectedMagic.family !== 'pdf') {
    addIndicator({
      id: 'file_magic_mismatch_pdf',
      category: 'file_signature',
      title: 'File Signature Mismatch (Spoofed PDF)',
      detail: `Named ".pdf" but file header magic bytes (${magicHex || 'EMPTY'}) identify as "${detectedMagic.type}".`,
      weight: detectedMagic.family === 'executable' || detectedMagic.family === 'script' ? 65 : 42,
    });
  } else if (['png', 'jpg', 'jpeg', 'gif'].includes(ext) && detectedMagic.family !== 'image') {
    addIndicator({
      id: 'file_magic_mismatch_img',
      category: 'file_signature',
      title: 'File Signature Mismatch (Spoofed Image)',
      detail: `Named ".${ext}" but file header identifies as "${detectedMagic.type}".`,
      weight: detectedMagic.family === 'executable' || detectedMagic.family === 'script' ? 65 : 40,
    });
  } else if (['txt', 'csv', 'doc', 'docx', 'xlsx'].includes(ext) && detectedMagic.family === 'executable') {
    addIndicator({
      id: 'file_magic_mismatch_exec',
      category: 'file_signature',
      title: 'Disguised Binary Executable',
      detail: `Named ".${ext}" but contains executable binary header (${detectedMagic.type}).`,
      weight: 70,
    });
  } else if (detectedMagic.family === 'executable' && !DANGEROUS_EXTENSIONS.has(ext)) {
    addIndicator({
      id: 'file_hidden_binary',
      category: 'file_signature',
      title: 'Hidden Executable Binary Header',
      detail: `Static header inspection identified "${detectedMagic.type}" regardless of filename.`,
      weight: 55,
    });
  }

  // Static printable string inspection (bounded to first 256KB for safety & speed)
  const inspectLen = Math.min(bytes.length, 262144);
  let textChunk = '';
  for (let i = 0; i < inspectLen; i++) {
    const b = bytes[i];
    textChunk += b >= 32 && b <= 126 ? String.fromCharCode(b) : ' ';
  }

  const scriptPatterns: Array<{ id: string; regex: RegExp; title: string; detail: string; weight: number }> = [
    {
      id: 'file_powershell_obf',
      regex: /(powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand|-w\s+hidden|-nop|downloadstring|iex\s*\())/i,
      title: 'Obfuscated PowerShell Execution String',
      detail: 'Contains encoded or hidden PowerShell download/execution instructions.',
      weight: 55,
    },
    {
      id: 'file_vba_macro_trigger',
      regex: /(AutoOpen|Auto_Open|Document_Open|Workbook_Open|WScript\.Shell|CreateObject\s*\(\s*["']WScript|VBAProject\.bin)/i,
      title: 'Auto-Executing Macro / Shell Trigger',
      detail: 'Static string inspection matched auto-run macro or Windows Script Host invocation patterns.',
      weight: 46,
    },
    {
      id: 'file_pdf_active_content',
      regex: /(\/JavaScript|\/JS\s|\/OpenAction|\/Launch|\/EmbeddedFile)/,
      title: 'Active PDF Script or Auto-Launch Action',
      detail: 'PDF structure contains embedded JavaScript or automatic open/launch actions.',
      weight: 44,
    },
    {
      id: 'file_cmd_shell_dropper',
      regex: /(cmd\.exe\s+\/c|curl\s+https?:\/\/.*\|\s*(?:sh|bash)|wget\s+https?:\/\/.*\|\s*(?:sh|bash)|chmod\s+\+x\s+\/tmp\/|\/dev\/tcp\/)/i,
      title: 'Shell Dropper / Remote Payload Fetch Command',
      detail: 'Contains shell commands that fetch and execute remote scripts or open reverse shells.',
      weight: 54,
    },
    {
      id: 'file_js_obfuscation',
      regex: /(eval\s*\(\s*(?:atob|unescape|String\.fromCharCode)|ActiveXObject\s*\()/i,
      title: 'Obfuscated Script Evaluation',
      detail: 'Contains dynamic eval/ActiveX obfuscation patterns typical of script droppers.',
      weight: 42,
    },
  ];

  for (const pat of scriptPatterns) {
    if (pat.regex.test(textChunk)) {
      addIndicator({
        id: pat.id,
        category: 'macro_script',
        title: pat.title,
        detail: pat.detail,
        weight: pat.weight,
      });
    }
  }

  // Shannon entropy check for non-compressed formats (packed/encrypted payload detection)
  const naturallyCompressed = new Set(['zip', 'gz', 'png', 'jpg', 'jpeg', 'webp', 'mp4', 'docx', 'xlsx', 'pptx', 'pdf']);
  if (bytes.length >= 256 && entropy >= 7.2 && !naturallyCompressed.has(ext)) {
    addIndicator({
      id: 'file_high_entropy',
      category: 'entropy_obfuscation',
      title: 'High Shannon Entropy (Packed / Encrypted Payload)',
      detail: `Measured entropy ${entropy} bits/byte exceeds 7.2 threshold for a ".${ext || 'unknown'}" file, suggesting packing or encryption.`,
      weight: 28,
    });
  }

  const riskScore = Math.min(100, Math.round(score));
  const { verdict, severity } = classifyScore(riskScore);

  const recommendedAutomatedActions: string[] = [];
  if (verdict !== 'safe') {
    recommendedAutomatedActions.push('Quarantine attachment record (non-executable isolation) with SHA-256 fingerprint');
    recommendedAutomatedActions.push('Create security incident and notify administrators');
  }

  return {
    channel: 'attachment',
    targetLabel: filename.slice(0, 120),
    rawExcerpt: `Filename: ${filename} | Size: ${bytes.length} bytes | Detected Header: ${detectedMagic.type} | Entropy: ${entropy} bits/byte | SHA-256: ${input.sha256.slice(0, 24)}...`,
    verdict,
    severity,
    riskScore,
    indicators,
    extractedUrls: [],
    offlineExplanation: buildOfflineExplanation('attachment', verdict, severity, riskScore, indicators),
    fileMetadata: {
      filename,
      mimeType: input.mimeType || 'application/octet-stream',
      sizeBytes: bytes.length,
      sha256: input.sha256,
      magicBytesHex: magicHex,
      detectedFileType: detectedMagic.type,
      entropy,
    },
    recommendedAutomatedActions,
  };
}
