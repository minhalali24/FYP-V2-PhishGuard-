// PhishGuard AI - Background Service Worker
// Stage 1: Check local blacklist (instant)
// Stage 2: Run Deep Learning model (if not in blacklist)

// Import TensorFlow.js libraries (use relative paths for service worker)
importScripts('lib/tf-core.min.js', 'lib/tf-layers.min.js', 'lib/tf-backend-cpu.min.js');
// Import local blacklist module
importScripts('blacklist.js');

console.log('[PhishGuard] Background service worker loaded');

let model = null;
let vocab = null;
let initialized = false;
let blacklistInitialized = false;
const detectedPhishingUrls = new Map(); // Cache of detected phishing URLs
const domainAgeCache = new Map(); // Cache domain age results

// ============================================================================
// DOMAIN AGE CHECK (RDAP API)
// ============================================================================

async function checkDomainAge(domain) {
    /**
     * Checks domain age using RDAP API (free, no API key needed)
     * Results are cached to avoid hitting rate limits
     * @param {string} domain - Domain name (e.g., "example.com")
     * @returns {object} Domain age info { age: number, creationDate: string, cached: boolean } or null
     */
    
    // Check cache first
    if (domainAgeCache.has(domain)) {
        const cached = domainAgeCache.get(domain);
        console.log(`[PhishGuard] Domain age (cached): ${domain} = ${cached.age} days old`);
        return { ...cached, cached: true };
    }
    
    try {
        console.log(`[PhishGuard] Checking domain age for: ${domain}`);
        
        // Call RDAP API
        const response = await fetch(`https://rdap.org/domain/${domain}`, {
            method: 'GET',
            headers: {
                'Accept': 'application/json'
            }
        });
        
        if (!response.ok) {
            console.warn(`[PhishGuard] RDAP API returned status ${response.status} for ${domain}`);
            return null;
        }
        
        const data = await response.json();
        
        // Find registration event in events array
        if (!data.events || !Array.isArray(data.events)) {
            console.warn('[PhishGuard] No events data in RDAP response');
            return null;
        }
        
        const registrationEvent = data.events.find(
            event => event.eventAction === 'registration'
        );
        
        if (!registrationEvent || !registrationEvent.eventDate) {
            console.warn('[PhishGuard] No registration date found in RDAP data');
            return null;
        }
        
        // Calculate age
        const creationDate = new Date(registrationEvent.eventDate);
        const now = new Date();
        const ageInMilliseconds = now - creationDate;
        const ageInDays = Math.floor(ageInMilliseconds / (1000 * 60 * 60 * 24));
        
        const result = {
            age: ageInDays,
            creationDate: registrationEvent.eventDate,
            cached: false
        };
        
        // Cache the result (domain age doesn't change frequently)
        domainAgeCache.set(domain, { age: ageInDays, creationDate: registrationEvent.eventDate });
        
        console.log(`[PhishGuard] Domain age: ${domain} = ${ageInDays} days old (created: ${registrationEvent.eventDate})`);
        
        return result;
        
    } catch (error) {
        console.error(`[PhishGuard] Domain age check failed for ${domain}:`, error.message);
        return null;
    }
}

// ============================================================================
// HEURISTIC SECURITY CHECKS
// ============================================================================

function checkSSL(url) {
    /**
     * Checks if URL uses HTTPS encryption
     * @returns {object} SSL check result with status and risk score
     */
    const hasHTTPS = url.startsWith('https://');
    return {
        hasHTTPS,
        secure: hasHTTPS,
        riskScore: hasHTTPS ? 0 : 25,
        message: hasHTTPS ? 'Secure HTTPS connection' : 'Insecure HTTP connection'
    };
}

async function analyzeDomainPatterns(url) {
    /**
     * Analyzes URL and domain patterns (local heuristics - no API needed)
     * Checks for suspicious patterns without external API calls
     * Note: Does not check actual domain age (requires WHOIS API)
     * @returns {object} Domain pattern analysis result
     */
    try {
        const urlObj = new URL(url);
        const domain = urlObj.hostname;
        let riskScore = 0;
        const suspiciousFactors = [];
        
        // Check 1: IP address instead of domain
        const ipPattern = /^(\d{1,3}\.){3}\d{1,3}$/;
        if (ipPattern.test(domain)) {
            riskScore += 40;
            suspiciousFactors.push('Using IP address instead of domain');
        }
        
        // Check 2: Suspicious TLDs (commonly used in phishing)
        const suspiciousTLDs = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work', 
                                '.club', '.live', '.online', '.site', '.website', '.space'];
        const hasSuspiciousTLD = suspiciousTLDs.some(tld => domain.endsWith(tld));
        if (hasSuspiciousTLD) {
            riskScore += 20;
            suspiciousFactors.push('Suspicious domain extension');
        }
        
        // Check 3: Very long domain (often used to hide real intent)
        if (domain.length > 50) {
            riskScore += 15;
            suspiciousFactors.push('Unusually long domain name');
        }
        
        // Check 4: Multiple subdomains (e.g., paypal.security.verify.site.com)
        const subdomainCount = domain.split('.').length - 2;
        if (subdomainCount > 2) {
            riskScore += 15;
            suspiciousFactors.push('Multiple suspicious subdomains');
        }
        
        // Check 5: Domain contains numbers (common in phishing)
        if (/\d/.test(domain.split('.')[0])) {
            riskScore += 5;
            suspiciousFactors.push('Domain contains numbers');
        }
        
        // Check 7: Contains hyphens (often used to mimic legitimate domains)
        if (domain.includes('-') && domain.split('-').length > 2) {
            riskScore += 10;
            suspiciousFactors.push('Multiple hyphens in domain');
        }
        
        // Check 8: Homograph/lookalike characters (e.g., paypa1.com instead of paypal.com)
        // This is a simplified check - could be expanded
        if (/[0o1il]/i.test(domain)) {
            // Only flag if it's near known brand names
            const brands = ['paypal', 'amazon', 'microsoft', 'google', 'apple', 'facebook'];
            if (brands.some(brand => {
                const similarity = calculateSimilarity(domain.toLowerCase(), brand);
                return similarity > 0.6 && similarity < 1.0;
            })) {
                riskScore += 20;
                suspiciousFactors.push('Possible brand impersonation');
            }
        }
        
        // Check 9: Suspicious URL path patterns
        const path = urlObj.pathname.toLowerCase();
        
        // PHP/ASP files in unusual directories (common phishing pattern)
        const suspiciousPathPatterns = [
            /\/(fonts?|images?|css|js|assets?)\/.*\.(php|asp|jsp|cgi)/i,  // PHP in static folders
            /\/(language|lang|locale)\/.*\.(php|asp)/i,  // PHP in language folders
            /\/wp-(content|includes)\/.*\.(php|asp)/i,  // Compromised WordPress
            /\/(temp|tmp|cache)\/.*\.(php|html)/i,  // Temp folders with scripts
        ];
        
        if (suspiciousPathPatterns.some(pattern => pattern.test(urlObj.pathname))) {
            riskScore += 25;
            suspiciousFactors.push('Suspicious file location (PHP in unusual directory)');
        }
        
        // Very deep paths (> 4 levels) with scripts
        const pathDepth = path.split('/').filter(p => p.length > 0).length;
        if (pathDepth > 4 && /\.(php|asp|jsp|cgi|html)/.test(path)) {
            riskScore += 15;
            suspiciousFactors.push('Unusually deep path structure');
        }
        
        // Suspicious path keywords
        const pathKeywords = ['verify', 'update', 'confirm', 'secure', 'account', 'login', 'signin', 'billing', 'suspend'];
        if (pathKeywords.some(keyword => path.includes(keyword))) {
            riskScore += 15;
            suspiciousFactors.push('Suspicious keywords in URL path');
        }
        
        const suspicious = riskScore > 10;
        
        return {
            checked: true,
            domain: domain,
            suspicious: suspicious,
            riskScore: riskScore,
            suspiciousFactors: suspiciousFactors,
            message: suspicious 
                ? `${suspiciousFactors[0] || 'Suspicious patterns detected'}` 
                : 'No suspicious patterns'
        };
        
    } catch (error) {
        console.error('[PhishGuard] Domain analysis error:', error);
        return {
            checked: false,
            domain: null,
            suspicious: false,
            riskScore: 0,
            suspiciousFactors: [],
            message: 'Domain analysis failed'
        };
    }
}

// Helper function to calculate string similarity
function calculateSimilarity(str1, str2) {
    const longer = str1.length > str2.length ? str1 : str2;
    const shorter = str1.length > str2.length ? str2 : str1;
    
    if (longer.length === 0) return 1.0;
    
    const editDistance = levenshteinDistance(longer, shorter);
    return (longer.length - editDistance) / longer.length;
}

// Levenshtein distance algorithm
function levenshteinDistance(str1, str2) {
    const matrix = [];
    
    for (let i = 0; i <= str2.length; i++) {
        matrix[i] = [i];
    }
    
    for (let j = 0; j <= str1.length; j++) {
        matrix[0][j] = j;
    }
    
    for (let i = 1; i <= str2.length; i++) {
        for (let j = 1; j <= str1.length; j++) {
            if (str2.charAt(i - 1) === str1.charAt(j - 1)) {
                matrix[i][j] = matrix[i - 1][j - 1];
            } else {
                matrix[i][j] = Math.min(
                    matrix[i - 1][j - 1] + 1,
                    matrix[i][j - 1] + 1,
                    matrix[i - 1][j] + 1
                );
            }
        }
    }
    
    return matrix[str2.length][str1.length];
}

async function combineRiskScores(mlConfidence, sslCheck, domainAge) {
    /**
     * Combines ML prediction with heuristic checks (SSL, domain age) to produce final risk assessment
     * @param {number} mlConfidence - Deep Learning model confidence (0-1)
     * @param {object} sslCheck - SSL check result
     * @param {object|null} domainAge - Domain age info {age, creationDate} or null
     * @returns {object} Combined risk assessment
     */
    
    // Start with ML confidence (0-1 scale)
    let totalRiskScore = mlConfidence * 100; // Convert to 0-100
    
    // Add SSL penalty
    totalRiskScore += sslCheck.riskScore;
    
    // Add domain age penalty (only if domain age was successfully retrieved)
    let domainAgeRisk = 0;
    if (domainAge && domainAge.age !== null) {
        if (domainAge.age < 30) {
            // Very new domains are highly suspicious
            domainAgeRisk = 25;
            totalRiskScore += domainAgeRisk;
        } else if (domainAge.age < 90) {
            // Domains less than 3 months old are moderately suspicious
            domainAgeRisk = 10;
            totalRiskScore += domainAgeRisk;
        }
        // Domains older than 90 days don't add risk
    }
    
    // Cap at 100
    totalRiskScore = Math.min(totalRiskScore, 100);
    
    // Convert back to 0-1 probability
    const adjustedConfidence = totalRiskScore / 100;
    
    // Recalculate risk level
    const adjustedRiskLevel = mapProbabilityToRiskLevel(adjustedConfidence);
    
    // Determine if phishing (LOWERED THRESHOLD: 70% instead of 99%)
    // 99% was too high - most real phishing sites score 60-90% suspicious
    const isPhishing = adjustedConfidence > 0.70; // Block if 70%+ suspicious
    
    return {
        originalMLConfidence: mlConfidence,
        adjustedConfidence,
        adjustedRiskLevel,
        isPhishing,
        heuristicChecks: {
            ssl: sslCheck,
            domainAge: domainAge ? {
                age: domainAge.age,
                creationDate: domainAge.creationDate,
                riskScore: domainAgeRisk
            } : null
        }
    };
}

// ============================================================================
// RISK LEVEL MAPPING
// ============================================================================

function mapProbabilityToRiskLevel(probability) {
    /**
     * Maps a probability score to a risk level category.
     * Aligned with 0.99 blocking threshold.
     * 
     * @param {number} probability - A probability score between 0.0 and 1.0
     * @returns {string} Risk level - "Low", "Medium", "High", or "Critical"
     */
    if (probability <= 0.50) {
        return "Low";
    } else if (probability <= 0.90) {
        return "Medium";
    } else if (probability <= 0.98) {
        return "High";
    } else {
        return "Critical";
    }
}

// ============================================================================
// IGNORED URLS STORAGE MANAGEMENT
// ============================================================================

function getDomainAndPath(url) {
    try {
        const urlObj = new URL(url);
        // Return origin + pathname (no query string or hash)
        return urlObj.origin + urlObj.pathname;
    } catch (error) {
        console.error('[PhishGuard] Invalid URL:', url);
        return url;
    }
}

async function getIgnoredUrls() {
    return new Promise((resolve) => {
        chrome.storage.local.get(['ignoredUrls'], function(result) {
            resolve(result.ignoredUrls || []);
        });
    });
}

function isUrlIgnored(url, ignoredUrls) {
    const urlDomainPath = getDomainAndPath(url);
    return ignoredUrls.some(ignoredUrl => {
        const ignoredDomainPath = getDomainAndPath(ignoredUrl);
        return urlDomainPath === ignoredDomainPath;
    });
}

// ============================================================================
// LOAD MODEL AND VOCABULARY
// ============================================================================

async function loadModel() {
    if (model) return true;
    
    try {
        console.log('[PhishGuard] Loading model...');
        
        // Wait for tf to be available
        let attempts = 0;
        while (typeof tf === 'undefined' && attempts < 50) {
            await new Promise(r => setTimeout(r, 100));
            attempts++;
        }
        
        if (typeof tf === 'undefined') {
            console.error('[PhishGuard] TensorFlow not available');
            return false;
        }
        
        const modelUrl = chrome.runtime.getURL('models/model.json');
        console.log('[PhishGuard] Model URL:', modelUrl);
        
        model = await tf.loadLayersModel(tf.io.http(modelUrl));
        console.log('[PhishGuard] ✅ Deep Learning model loaded successfully');
        return true;
    } catch (error) {
        console.error('[PhishGuard] Model load error:', error);
        return false;
    }
}

async function loadVocab() {
    if (vocab) return true;
    
    try {
        console.log('[PhishGuard] Loading vocabulary...');
        const vocabUrl = chrome.runtime.getURL('models/vocabulary.json');
        const vocabResponse = await fetch(vocabUrl);
        const vocabData = await vocabResponse.json();
        vocab = vocabData.char_to_idx || vocabData;
        console.log('[PhishGuard] ✅ Vocabulary loaded:', Object.keys(vocab).length, 'characters');
        return true;
    } catch (error) {
        console.error('[PhishGuard] Vocab load error:', error);
        return false;
    }
}

async function loadBlacklist() {
    if (blacklistInitialized) return true;
    
    try {
        console.log('[PhishGuard] Loading local blacklist...');
        await localBlacklist.initialize();
        blacklistInitialized = true;
        const stats = localBlacklist.getStats();
        console.log(`[PhishGuard] ✅ Blacklist loaded: ${stats.domains} domains, ${stats.urls} URLs`);
        return true;
    } catch (error) {
        console.error('[PhishGuard] Blacklist load error:', error);
        blacklistInitialized = true; // Continue without blacklist
        return false;
    }
}

// ============================================================================
// URL TO SEQUENCE CONVERSION
// ============================================================================

function urlToSequence(url) {
    if (!vocab) return null;
    
    let sequence = [];
    url = url.toLowerCase();
    
    for (let char of url) {
        sequence.push(char in vocab ? vocab[char] : 0);
    }
    
    // Pad to 512 characters
    while (sequence.length < 512) {
        sequence.push(0);
    }
    
    return sequence.slice(0, 512);
}

// ============================================================================
// PREDICT IF URL IS PHISHING
// ============================================================================

async function predictURL(url) {
    if (!model || !vocab) {
        console.log('[PhishGuard] Model or vocab not loaded');
        return null;
    }
    
    try {
        const sequence = urlToSequence(url);
        if (!sequence) return null;
        
        const inputTensor = tf.tensor2d([sequence], [1, 512], 'int32');
        const outputTensor = model.predict(inputTensor);
        const output = await outputTensor.data();
        const confidence = output[0];
        
        inputTensor.dispose();
        outputTensor.dispose();
        
        return confidence;
    } catch (error) {
        console.error('[PhishGuard] Prediction error:', error);
        return null;
    }
}

// ============================================================================
// INITIALIZE SYSTEM ON FIRST RUN
// ============================================================================

async function initialize() {
    if (initialized) return true;
    
    console.log('[PhishGuard] First request - initializing two-stage detection system...');
    console.log('[PhishGuard] Stage 1: Local Blacklist');
    console.log('[PhishGuard] Stage 2: Deep Learning CNN Model');
    
    // Load blacklist first (faster, should be instant)
    const blacklistLoaded = await loadBlacklist();
    if (!blacklistLoaded) {
        console.warn('[PhishGuard] ⚠️ Blacklist failed to load - continuing with Deep Learning only');
    }
    
    // Load vocabulary
    const vocabLoaded = await loadVocab();
    if (!vocabLoaded) {
        console.error('[PhishGuard] ❌ Failed to load vocabulary');
        return false;
    }
    
    // Load Deep Learning model
    const modelLoaded = await loadModel();
    if (!modelLoaded) {
        console.error('[PhishGuard] ❌ Failed to load model');
        return false;
    }
    
    initialized = true;
    console.log('[PhishGuard] ✅ Two-stage detection system ready!');
    return true;
}

// ============================================================================
// TWO-STAGE URL CHECK (BLACKLIST → DEEP LEARNING MODEL)
// ============================================================================

async function checkURL(url) {
    // Skip internal URLs
    if (url.startsWith('chrome://') || 
        url.startsWith('about:') ||
        url.startsWith('chrome-extension://') ||
        url.startsWith('data:') ||
        url.startsWith('blob:')) {
        return { isPhishing: false, source: 'internal' };
    }
    
    // Skip if not http/https
    if (!url.startsWith('http://') && !url.startsWith('https://')) {
        return { isPhishing: false, source: 'non-http' };
    }
    
    // Initialize if needed
    if (!initialized) {
        const initSuccess = await initialize();
        if (!initSuccess) {
            return { isPhishing: false, source: 'init_failed' };
        }
    }
    
    console.log('[PhishGuard] 🔍 Checking URL:', url.substring(0, 60) + '...');
    
    // ============================================================================
    // STAGE 1: CHECK LOCAL BLACKLIST (Instant)
    // ============================================================================
    
    const blacklistResult = localBlacklist.checkUrl(url);
    
    if (blacklistResult.found) {
        console.log(`[PhishGuard] ⚠️ STAGE 1: Found in blacklist - ${blacklistResult.message}`);
        return {
            isPhishing: true,
            source: 'blacklist',
            confidence: blacklistResult.confidence,
            riskLevel: blacklistResult.riskLevel,
            message: blacklistResult.message,
            detectionStage: 1,
            detectionMethod: 'Local Blacklist'
        };
    }
    
    console.log('[PhishGuard] ✓ STAGE 1: Not in blacklist - proceeding to Deep Learning model');
    
    // ============================================================================
    // STAGE 2: RUN DEEP LEARNING MODEL
    // ============================================================================
    
    console.log('[PhishGuard] 🧠 STAGE 2: Running Deep Learning CNN...');
    const confidence = await predictURL(url);
    
    if (confidence === null) {
        console.log('[PhishGuard] ❌ Deep Learning prediction failed');
        return { isPhishing: false, source: 'dl_failed' };
    }
    
    console.log(`[PhishGuard] 🧠 Deep Learning Confidence: ${(confidence * 100).toFixed(2)}%`);
    
    // Run heuristic checks (fast - no API calls)
    const sslCheck = checkSSL(url);
    
    // ============================================================================
    // FAST DECISION: Block immediately if confidence is very high (>95%)
    // Domain age check happens in background for display purposes
    // ============================================================================
    
    let domainAge = null;
    const shouldCheckDomainAge = confidence > 0.50;
    
    // For very high confidence (>95%), don't wait for domain age check
    // Block immediately to prevent phishing page from loading
    if (confidence > 0.95) {
        console.log('[PhishGuard] ⚡ HIGH CONFIDENCE - Blocking immediately without domain age check');
        
        // Start domain age check in background (don't wait)
        if (shouldCheckDomainAge) {
            try {
                const urlObj = new URL(url);
                const domain = urlObj.hostname;
                // Fire and forget - result will be cached for later
                checkDomainAge(domain).then(result => {
                    if (result) {
                        console.log(`[PhishGuard] 📅 Background check: Domain age = ${result.age} days`);
                    }
                }).catch(err => {
                    console.error('[PhishGuard] Background domain age check failed:', err);
                });
            } catch (error) {
                console.error('[PhishGuard] Domain age background check error:', error);
            }
        }
        
        // Proceed with blocking immediately (domain age will be null)
    } else if (shouldCheckDomainAge) {
        // For medium confidence (50-95%), wait for domain age check
        // This adds important context for borderline cases
        try {
            const urlObj = new URL(url);
            const domain = urlObj.hostname;
            console.log('[PhishGuard] 📅 CNN flagged as suspicious - checking domain age...');
            domainAge = await checkDomainAge(domain);
            
            if (domainAge && domainAge.age !== null) {
                console.log(`[PhishGuard] 📅 Domain Age: ${domainAge.age} days old`);
                if (domainAge.age < 30) {
                    console.log('[PhishGuard] 🚩 WARNING: Domain is less than 30 days old!');
                } else if (domainAge.age < 90) {
                    console.log('[PhishGuard] ⚠️ Domain is less than 90 days old');
                }
            }
        } catch (error) {
            console.error('[PhishGuard] Domain age check error:', error);
        }
    } else {
        console.log('[PhishGuard] ✓ CNN confidence low (<50%), skipping domain age check');
    }
    
    // Combine all checks
    const combined = await combineRiskScores(confidence, sslCheck, domainAge);
    
    console.log(`[PhishGuard] 📊 Original DL: ${(confidence * 100).toFixed(2)}% | Adjusted: ${(combined.adjustedConfidence * 100).toFixed(2)}%`);
    console.log(`[PhishGuard] 🔒 SSL: ${sslCheck.message}`);
    if (domainAge && domainAge.age !== null) {
        console.log(`[PhishGuard] 📅 Domain Age: ${domainAge.age} days (Risk: +${combined.heuristicChecks.domainAge?.riskScore || 0})`);
    }
    console.log(`[PhishGuard] 📈 Risk Level: ${combined.adjustedRiskLevel}`);
    
    const isPhishing = combined.isPhishing;
    
    if (isPhishing) {
        console.log('[PhishGuard] ⚠️ PHISHING DETECTED via Deep Learning Model');
    } else {
        console.log('[PhishGuard] ✅ URL appears SAFE');
    }
    
    return {
        isPhishing,
        source: 'deep_learning',
        detectionStage: 2,
        detectionMethod: 'Deep Learning CNN',
        confidence: combined.adjustedConfidence,
        originalDLConfidence: confidence,
        riskLevel: combined.adjustedRiskLevel,
        heuristicChecks: combined.heuristicChecks
    };
}

// ============================================================================
// EXTENSION STATE MANAGEMENT (ACTIVE/INACTIVE)
// ============================================================================

async function isExtensionActive() {
    return new Promise((resolve) => {
        chrome.storage.local.get(['extensionActive'], (result) => {
            // Default to inactive (false) if not set
            const isActive = result.extensionActive !== undefined ? result.extensionActive : false;
            resolve(isActive);
        });
    });
}

// ============================================================================
// INTERCEPT NAVIGATION & REDIRECT TO WARNING
// ============================================================================

// Listen for navigation requests
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
    // Only check main frame (not iframes)
    if (details.frameId !== 0) return;
    
    // Check if extension is active
    const isActive = await isExtensionActive();
    if (!isActive) {
        console.log('[PhishGuard] Extension is inactive - skipping URL check');
        return;
    }
    
    const url = details.url;
    const tabId = details.tabId;
    
    console.log('[PhishGuard] Navigation detected:', url);
    
    // Check if URL is in ignored list (user clicked "Continue anyway")
    const ignoredUrls = await getIgnoredUrls();
    if (isUrlIgnored(url, ignoredUrls)) {
        console.log('[PhishGuard] URL is in ignored list, skipping check:', url);
        return;
    }
    
    // Check if URL is phishing
    const result = await checkURL(url);
    
    if (result.isPhishing) {
        console.log('[PhishGuard] Intercepting phishing URL for tab', tabId);
        
        // Store the detected phishing URL
        detectedPhishingUrls.set(tabId, result);
        
        // Build warning URL with all detection data
        let warningUrl = chrome.runtime.getURL(
            'warning.html?url=' + encodeURIComponent(url) + 
            '&confidence=' + encodeURIComponent(result.confidence.toFixed(4)) +
            '&riskLevel=' + encodeURIComponent(result.riskLevel)
        );
        
        // Add SSL status
        if (result.heuristicChecks && result.heuristicChecks.ssl) {
            warningUrl += '&sslSecure=' + encodeURIComponent(result.heuristicChecks.ssl.secure);
            warningUrl += '&sslMessage=' + encodeURIComponent(result.heuristicChecks.ssl.message);
        }
        
        // Add domain age if available (might be null for high-confidence instant blocks)
        if (result.heuristicChecks && result.heuristicChecks.domainAge) {
            warningUrl += '&domainAge=' + encodeURIComponent(result.heuristicChecks.domainAge.age);
            warningUrl += '&domainCreated=' + encodeURIComponent(result.heuristicChecks.domainAge.creationDate);
        }
        
        console.log('[PhishGuard] ⚡ BLOCKING - Redirecting to warning page immediately');
        
        // IMMEDIATE REDIRECT - Don't wait for anything else
        // Add error handling to prevent errors when tab is closed
        chrome.tabs.update(tabId, { url: warningUrl }).catch((error) => {
            // Tab might have been closed or is invalid - log and continue silently
            if (error.message && error.message.includes('No tab with id')) {
                console.log('[PhishGuard] Tab was closed before redirect could complete - this is normal');
            } else {
                console.warn('[PhishGuard] Could not redirect tab (tab may have been closed):', error.message);
            }
        });
    }
}, {
    url: [
        { schemes: ['http', 'https'] }
    ]
});

// ============================================================================
// LISTEN FOR TAB UPDATES (for popup detection)
// ============================================================================

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === 'complete' && tab.url) {
        // This is just for logging - real interception happens in onBeforeNavigate
        console.log('[PhishGuard] Tab update - URL:', tab.url);
    }
});

// ============================================================================
// CLEANUP: Remove from cache when tab closes
// ============================================================================

chrome.tabs.onRemoved.addListener((tabId) => {
    detectedPhishingUrls.delete(tabId);
});

// ============================================================================
// SERVICE WORKER KEEP-ALIVE (for Manifest V3)
// ============================================================================

chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === 'keepAlive') {
        console.log('[PhishGuard] Service worker keep-alive ping');
    }
});

// ============================================================================
// MESSAGE HANDLER - Add URL to blacklist
// ============================================================================

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.type === 'ADD_TO_BLACKLIST') {
        const url = request.url;
        console.log('[PhishGuard] Received request to add URL to blacklist:', url);
        
        // Ensure blacklist is initialized before adding
        (async () => {
            try {
                // Initialize blacklist if not already initialized
                if (!blacklistInitialized) {
                    await loadBlacklist();
                }
                
                // Check if URL is already in blacklist (prevent duplicates)
                const checkResult = localBlacklist.checkUrl(url);
                if (checkResult.found) {
                    console.log('[PhishGuard] ⚠️ URL already in blacklist - skipping duplicate:', checkResult.message);
                    sendResponse({ success: true, message: 'URL already in blacklist (duplicate prevented)', duplicate: true });
                    return;
                }
                
                // Add to blacklist (method also checks for duplicates internally)
                const added = await localBlacklist.addToBlacklist(url);
                if (added) {
                    console.log('[PhishGuard] ✅ URL added to blacklist successfully');
                    sendResponse({ success: true, message: 'URL added to blacklist', duplicate: false });
                } else {
                    console.log('[PhishGuard] URL was already in blacklist (duplicate prevented)');
                    sendResponse({ success: true, message: 'URL already in blacklist (duplicate prevented)', duplicate: true });
                }
            } catch (error) {
                console.error('[PhishGuard] Failed to add URL to blacklist:', error);
                sendResponse({ success: false, message: error.message });
            }
        })();
        
        // Return true to indicate we will send a response asynchronously
        return true;
    }
});

// ============================================================================
// STARTUP
// ============================================================================

console.log('[PhishGuard] Background service worker ready');
console.log('[PhishGuard] Using webNavigation API for real-time interception');
console.log('[PhishGuard] Monitoring navigation for phishing URLs...');

chrome.runtime.onInstalled.addListener(() => {
    console.log('[PhishGuard] Extension installed successfully');
});
