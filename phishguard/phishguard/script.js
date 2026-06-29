// ---------- Data ----------

const POPULAR_BRANDS = [
  "paypal", "google", "facebook", "amazon", "apple", "microsoft",
  "netflix", "instagram", "whatsapp", "twitter", "linkedin", "bankofamerica",
  "chase", "wellsfargo", "outlook", "dropbox", "icloud", "github", "ebay", "yahoo"
];

const SUSPICIOUS_TLDS = [
  "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "work", "info",
  "win", "loan", "click", "link", "buzz", "rest", "icu", "cam"
];

const SUSPICIOUS_KEYWORDS = [
  "login", "secure", "verify", "account", "update", "confirm", "signin",
  "banking", "password", "billing", "security", "alert", "unlock", "support",
  "webscr", "suspend"
];

const EDU_CONTENT = [
  {
    title: "Why is HTTP dangerous?",
    body: "HTTP does not encrypt communication between your browser and the website. Anyone on the same network (public WiFi, ISP, attacker) can read or alter the data you send — including passwords and card numbers. HTTPS encrypts this traffic using TLS, so always look for the padlock icon."
  },
  {
    title: "Why does URL length matter?",
    body: "Attackers often use very long URLs to hide the real, suspicious part of the link, push it out of view in the address bar, or include encoded tracking/redirect parameters that disguise the destination."
  },
  {
    title: "Why is using a raw IP address suspicious?",
    body: "Legitimate businesses almost always use a registered domain name, not a bare IP address (e.g. http://192.168.1.5/login). Phishers use IPs to avoid domain registration records and quickly rotate infrastructure."
  },
  {
    title: "What's wrong with too many subdomains?",
    body: "A URL like secure.login.paypal.verify-account.com is NOT a PayPal domain — 'paypal' is just a subdomain of 'verify-account.com'. Excess subdomains are used to trick users into recognizing a trusted brand name embedded in the wrong place."
  },
  {
    title: "Why are keywords like 'login' or 'verify' a red flag?",
    body: "Phishing pages mimic urgency and trust ('verify your account now', 'secure-login') to pressure victims into entering credentials quickly without checking the actual domain."
  },
  {
    title: "What's typosquatting?",
    body: "Typosquatting registers domains that look almost identical to a real brand (paypa1.com, gooogle.com, faceboook.com) by swapping letters, adding extras, or replacing letters with numbers — hoping you won't notice the difference."
  },
  {
    title: "Why do suspicious TLDs matter?",
    body: "Domains ending in .tk, .xyz, .top, .click, etc. are extremely cheap or free to register and have minimal identity verification, making them a favorite for disposable phishing campaigns."
  },
  {
    title: "Why does the '@' symbol in a URL matter?",
    body: "Browsers ignore everything before '@' in a URL's authority section. A link like https://google.com@evil.com actually goes to evil.com, not Google — attackers use this to fake legitimacy."
  }
];

// ---------- Levenshtein distance for typosquat detection ----------

function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[a.length][b.length];
}

// ---------- Leetspeak normalization ----------

function deLeet(str) {
  return str
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s")
    .replace(/7/g, "t")
    .replace(/9/g, "g");
}

// ---------- Core analysis ----------

function analyzeUrl(rawInput) {
  let input = rawInput.trim();
  const usedHttp = /^http:\/\//i.test(input);
  if (!/^https?:\/\//i.test(input)) input = "https://" + input;

  let parsed;
  try {
    parsed = new URL(input);
  } catch (e) {
    return { error: "That doesn't look like a valid URL. Try something like https://example.com" };
  }

  const hostname = parsed.hostname.toLowerCase();
  const fullUrl = parsed.href;
  const reasons = [];
  let score = 0;

  // 1. HTTPS check
  if (usedHttp) {
    reasons.push({ bad: true, text: "Uses HTTP — traffic is not encrypted, credentials can be intercepted." });
    score += 20;
  } else {
    reasons.push({ bad: false, text: "Uses HTTPS — connection is encrypted." });
  }

  // 2. URL length
  if (fullUrl.length > 75) {
    reasons.push({ bad: true, text: `Very long URL (${fullUrl.length} characters) — often used to hide the real destination.` });
    score += 12;
  } else {
    reasons.push({ bad: false, text: "URL length looks normal." });
  }

  // 3. IP address as host
  const isIP = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
  if (isIP) {
    reasons.push({ bad: true, text: "Hostname is a raw IP address instead of a domain name." });
    score += 25;
  } else {
    reasons.push({ bad: false, text: "Doesn't use an IP address." });
  }

  // 4. Subdomain count
  const hostParts = hostname.split(".");
  const subdomainCount = Math.max(0, hostParts.length - 2);
  if (!isIP && subdomainCount >= 3) {
    reasons.push({ bad: true, text: `Too many subdomains (${subdomainCount}) — may be hiding the real domain.` });
    score += 12;
  } else if (!isIP) {
    reasons.push({ bad: false, text: "Subdomain structure looks normal." });
  }

  // 5. Suspicious keywords
  const lowerFull = fullUrl.toLowerCase();
  const foundKeywords = SUSPICIOUS_KEYWORDS.filter(k => lowerFull.includes(k));
  if (foundKeywords.length > 0) {
    reasons.push({ bad: true, text: `Contains suspicious keyword(s): ${foundKeywords.join(", ")}.` });
    score += 14 + Math.min(foundKeywords.length - 1, 2) * 5;
  } else {
    reasons.push({ bad: false, text: "No suspicious trust/urgency keywords found." });
  }

  // 6. Special characters (@ symbol, excessive hyphens)
  if (rawInput.includes("@")) {
    reasons.push({ bad: true, text: "Contains '@' symbol — browsers ignore text before it, often used to fake a real domain." });
    score += 18;
  }
  const hyphenCount = (hostname.match(/-/g) || []).length;
  if (hyphenCount >= 2) {
    reasons.push({ bad: true, text: `Domain has ${hyphenCount} hyphens — common in fake brand domains (e.g. paypal-secure-login.com).` });
    score += 10;
  } else if (!rawInput.includes("@")) {
    reasons.push({ bad: false, text: "No suspicious special characters detected." });
  }

  // 7. Typosquatting / number-letter substitution against popular brands
  // Check each hyphen/word-separated token in the domain label, not just the
  // label as a whole, so "paypa1-login-security" still flags "paypa1".
  const domainLabel = hostParts.length >= 2 ? hostParts[hostParts.length - 2] : hostname;
  const tokens = domainLabel.split("-").filter(Boolean);
  let typoBrand = null;
  let leetBrand = null;

  for (const token of tokens) {
    const normalizedToken = deLeet(token);
    for (const brand of POPULAR_BRANDS) {
      if (token === brand) continue; // exact legit match, not typo
      if (normalizedToken !== token && normalizedToken === brand) {
        leetBrand = brand;
      }
      const dist = levenshtein(normalizedToken, brand);
      if (dist > 0 && dist <= 2 && Math.abs(normalizedToken.length - brand.length) <= 2) {
        typoBrand = typoBrand || brand;
      }
    }
  }

  if (leetBrand) {
    reasons.push({ bad: true, text: `Numbers appear to replace letters to mimic "${leetBrand}" (e.g. paypa1 → paypal).` });
    score += 35;
  } else if (typoBrand) {
    reasons.push({ bad: true, text: `Domain closely resembles popular brand "${typoBrand}" — possible typosquatting.` });
    score += 30;
  } else {
    reasons.push({ bad: false, text: "No typosquatting of well-known brands detected." });
  }

  // 8. Suspicious TLD
  const tld = hostParts[hostParts.length - 1];
  if (!isIP && SUSPICIOUS_TLDS.includes(tld)) {
    reasons.push({ bad: true, text: `Uses a high-risk top-level domain (.${tld}), commonly used in phishing campaigns.` });
    score += 12;
  } else if (!isIP) {
    reasons.push({ bad: false, text: `Top-level domain (.${tld}) is not on the high-risk list.` });
  }

  score = Math.min(100, score);

  return { score, reasons, fullUrl, hostname };
}

// ---------- UI rendering ----------

const urlInput = document.getElementById("urlInput");
const analyzeBtn = document.getElementById("analyzeBtn");
const report = document.getElementById("report");
const analyzedUrlEl = document.getElementById("analyzedUrl");
const scoreCircle = document.getElementById("scoreCircle");
const scoreText = document.getElementById("scoreText");
const meterFill = document.getElementById("meterFill");
const riskLevel = document.getElementById("riskLevel");
const reasonsList = document.getElementById("reasonsList");
const recommendation = document.getElementById("recommendation");

function riskColor(score) {
  if (score >= 60) return "var(--danger)";
  if (score >= 30) return "var(--warn)";
  return "var(--safe)";
}

function riskLabel(score) {
  if (score >= 60) return "HIGH RISK";
  if (score >= 30) return "MEDIUM RISK";
  return "LOW RISK";
}

function renderReport(result, rawInput) {
  if (result.error) {
    alert(result.error);
    return;
  }

  report.classList.remove("hidden");
  analyzedUrlEl.textContent = result.fullUrl;

  const color = riskColor(result.score);

  scoreText.textContent = result.score + "%";
  scoreCircle.style.background = `conic-gradient(${color} ${result.score}%, var(--border) 0%)`;

  meterFill.style.width = result.score + "%";
  meterFill.style.background = color;

  riskLevel.textContent = riskLabel(result.score);
  riskLevel.style.color = color;
  riskLevel.style.border = `1px solid ${color}`;

  reasonsList.innerHTML = "";
  result.reasons.forEach(r => {
    const li = document.createElement("li");
    li.className = r.bad ? "bad" : "good";
    li.innerHTML = `<span>${r.bad ? "❌" : "✔️"}</span><span>${r.text}</span>`;
    reasonsList.appendChild(li);
  });

  recommendation.classList.remove("danger", "warn", "safe");
  let recText, recClass, recIcon;
  if (result.score >= 60) {
    recText = "Do not visit this website. It shows strong signs of being a phishing attempt.";
    recClass = "danger"; recIcon = "🚫";
  } else if (result.score >= 30) {
    recText = "Proceed with caution. Verify the domain manually before entering any personal information.";
    recClass = "warn"; recIcon = "⚠️";
  } else {
    recText = "No major red flags detected. Still, always double-check before entering sensitive data.";
    recClass = "safe"; recIcon = "✅";
  }
  recommendation.classList.add(recClass);
  recommendation.innerHTML = `<span style="font-size:1.4rem">${recIcon}</span><span>${recText}</span>`;

  report.scrollIntoView({ behavior: "smooth", block: "start" });
}

function runAnalysis() {
  const value = urlInput.value.trim();
  if (!value) {
    urlInput.focus();
    return;
  }
  const result = analyzeUrl(value);
  renderReport(result, value);
}

analyzeBtn.addEventListener("click", runAnalysis);
urlInput.addEventListener("keydown", e => {
  if (e.key === "Enter") runAnalysis();
});

document.querySelectorAll(".chip").forEach(chip => {
  chip.addEventListener("click", () => {
    urlInput.value = chip.dataset.url;
    runAnalysis();
  });
});

// ---------- Educational accordion ----------

const accordion = document.getElementById("accordion");
EDU_CONTENT.forEach(item => {
  const div = document.createElement("div");
  div.className = "accordion-item";
  div.innerHTML = `
    <div class="accordion-header">
      <span>${item.title}</span>
      <span class="arrow">▾</span>
    </div>
    <div class="accordion-body"><p>${item.body}</p></div>
  `;
  const header = div.querySelector(".accordion-header");
  const body = div.querySelector(".accordion-body");
  header.addEventListener("click", () => {
    const isOpen = div.classList.contains("open");
    document.querySelectorAll(".accordion-item").forEach(i => {
      i.classList.remove("open");
      i.querySelector(".accordion-body").style.maxHeight = null;
    });
    if (!isOpen) {
      div.classList.add("open");
      body.style.maxHeight = body.scrollHeight + "px";
    }
  });
  accordion.appendChild(div);
});
