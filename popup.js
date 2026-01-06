// PhishGuard AI - DIRECT MODEL LOADING (2 STATES ONLY)

console.log('[PhishGuard] Popup script loaded');
console.log('[PhishGuard] tf available:', typeof tf);
console.log('[PhishGuard] tf.lite available:', typeof tf?.lite);

let model = null;
let vocab = null;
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
        
        // Cache the result
        domainAgeCache.set(domain, { age: ageInDays, creationDate: registrationEvent.eventDate });
        
        console.log(`[PhishGuard] Domain age: ${domain} = ${ageInDays} days old (created: ${registrationEvent.eventDate})`);
        
        return result;
        
    } catch (error) {
        console.error(`[PhishGuard] Domain age check failed for ${domain}:`, error.message);
        return null;
    }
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
// URL PATTERN ANALYSIS (duplicate of background.js logic)
// ============================================================================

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
        
        // Check 8: Homograph/lookalike characters
        if (/[0o1il]/i.test(domain)) {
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
        
        const suspicious = riskScore > 20;
        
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

const loadingState = document.getElementById('loading-state');
const safeState = document.getElementById('safe-state');
const dangerousState = document.getElementById('dangerous-state');
const inactiveState = document.getElementById('inactive-state');
const closeBtn = document.getElementById('close-btn');
const darkModeToggle = document.getElementById('dark-mode-toggle');
const extensionToggle = document.getElementById('extension-toggle');
const extensionStatusLabel = document.getElementById('extension-status-label');
const ignoredItemsBtn = document.getElementById('ignored-items-btn');
const ignoredUrlsModal = document.getElementById('ignored-urls-modal');
const modalCloseBtn = document.getElementById('modal-close-btn');
const ignoredUrlsList = document.getElementById('ignored-urls-list');
const noIgnoredUrls = document.getElementById('no-ignored-urls');
const clearAllBtn = document.getElementById('clear-all-btn');

function hideAllStates() {
    loadingState.style.display = 'none';
    safeState.style.display = 'none';
    dangerousState.style.display = 'none';
    inactiveState.style.display = 'none';
}

function resetMoreInfo(stateEl) {
    const infoPanel = stateEl.querySelector('.more-info');
    const infoToggle = stateEl.querySelector('.info-toggle');
    if (infoPanel) {
        infoPanel.style.display = 'none';
    }
    if (infoToggle) {
        infoToggle.textContent = 'More info';
    }
}

async function updateSecurityIndicators(containerId, url, heuristicChecks, mlConfidence) {
    const container = document.getElementById(containerId);
    if (!container) return;
    
    const sslIndicator = container.querySelector('[id*="ssl-indicator"]');
    const domainAgeIndicator = container.querySelector('[id*="domain-age-indicator"]');
    
    // Update SSL indicator
    if (sslIndicator && heuristicChecks && heuristicChecks.ssl) {
        const ssl = heuristicChecks.ssl;
        const icon = ssl.hasHTTPS ? '✅' : '⚠️';
        const className = ssl.hasHTTPS ? 'pass' : 'fail';
        sslIndicator.className = 'indicator-item ' + className;
        sslIndicator.querySelector('.indicator-icon').textContent = icon;
        sslIndicator.querySelector('.indicator-text').textContent = ssl.message;
    }
    
    // Update domain age indicator (only if ML confidence > 50%)
    if (domainAgeIndicator && mlConfidence > 0.50) {
        try {
            const urlObj = new URL(url);
            const domain = urlObj.hostname;
            
            // Show indicator and set to loading state
            domainAgeIndicator.style.display = 'flex';
            domainAgeIndicator.className = 'indicator-item';
            domainAgeIndicator.querySelector('.indicator-text').textContent = 'Checking domain age...';
            
            // Check domain age
            const domainAge = await checkDomainAge(domain);
            
            if (domainAge && domainAge.age !== null) {
                const ageInDays = domainAge.age;
                let icon, className, text;
                
                if (ageInDays < 30) {
                    icon = '🚩';
                    className = 'fail';
                    text = `Domain: ${ageInDays} days old (High Risk!)`;
                } else if (ageInDays < 90) {
                    icon = '⚠️';
                    className = 'warning';
                    text = `Domain: ${ageInDays} days old (Caution)`;
                } else if (ageInDays < 365) {
                    icon = '📅';
                    className = 'pass';
                    text = `Domain: ${Math.floor(ageInDays / 30)} months old`;
                } else {
                    icon = '✅';
                    className = 'pass';
                    const years = Math.floor(ageInDays / 365);
                    text = `Domain: ${years} year${years > 1 ? 's' : ''} old`;
                }
                
                domainAgeIndicator.className = 'indicator-item ' + className;
                domainAgeIndicator.querySelector('.indicator-icon').textContent = icon;
                domainAgeIndicator.querySelector('.indicator-text').textContent = text;
            } else {
                // Failed to check domain age
                domainAgeIndicator.querySelector('.indicator-icon').textContent = '❓';
                domainAgeIndicator.querySelector('.indicator-text').textContent = 'Domain age: Unable to check';
            }
        } catch (error) {
            console.error('[PhishGuard] Domain age display error:', error);
            domainAgeIndicator.style.display = 'none';
        }
    } else if (domainAgeIndicator) {
        // Hide domain age indicator if ML confidence is low
        domainAgeIndicator.style.display = 'none';
    }
}

function showLoading() {
    hideAllStates();
    loadingState.style.display = 'block';
}

function showSafeState(url, confidence, time, heuristicChecks) {
    hideAllStates();
    safeState.style.display = 'block';
    document.getElementById('url-safe').textContent = url.length > 35 ? url.substring(0, 35) + '...' : url;
    
    document.getElementById('time-safe').textContent = time + 'ms';
    
    // Update security indicators (async)
    updateSecurityIndicators('security-indicators-safe', url, heuristicChecks, confidence);
    
    resetMoreInfo(safeState);
}

function showDangerousState(url, confidence, heuristicChecks) {
    hideAllStates();
    dangerousState.style.display = 'block';
    document.getElementById('url-dangerous').textContent = url.length > 35 ? url.substring(0, 35) + '...' : url;
    
    // Display phishing probability
    document.getElementById('confidence-dangerous').textContent = (confidence * 100).toFixed(1) + '%';
    
    // Calculate and display risk level
    const riskLevel = mapProbabilityToRiskLevel(confidence);
    const riskBadge = document.getElementById('risk-level-dangerous');
    riskBadge.textContent = riskLevel.toUpperCase();
    riskBadge.className = 'badge risk-' + riskLevel.toLowerCase();
    
    // Update security indicators (async)
    updateSecurityIndicators('security-indicators-dangerous', url, heuristicChecks, confidence);
    
    resetMoreInfo(dangerousState);
}

function urlToSequence(url) {
    if (!vocab) return null;
    
    let sequence = [];
    url = url.toLowerCase();
    
    for (let char of url) {
        sequence.push(char in vocab ? vocab[char] : 0);
    }
    
    while (sequence.length < 512) {
        sequence.push(0);
    }
    
    return sequence.slice(0, 512);
}

async function predictURL(url) {
    if (!model || !vocab) return null;
    
    try {
        const sequence = urlToSequence(url);
        if (!sequence) return null;
        
        // Create input tensor for model — use integer indices for Embedding
        const inputTensor = tf.tensor2d([sequence], [1, 512], 'int32');
        
        // Run inference
        const outputTensor = model.predict(inputTensor);
        
        // Get the prediction value
        const output = await outputTensor.data();
        const confidence = output[0];
        
        // Cleanup tensors
        inputTensor.dispose();
        outputTensor.dispose();
        
        return confidence;
    } catch (error) {
        console.error('[PhishGuard] Prediction error:', error);
        return null;
    }
}

async function loadModelFromJSON() {
    try {
        console.log('[PhishGuard] Loading model from JSON...');
        
        const modelUrl = chrome.runtime.getURL('models/model.json');
        console.log('[PhishGuard] Model URL:', modelUrl);
        
        // Load using TensorFlow.js loadLayersModel
        model = await tf.loadLayersModel(tf.io.http(modelUrl));
        
        console.log('[PhishGuard] Model loaded successfully');
        return true;
    } catch (error) {
        console.error('[PhishGuard] Model load error:', error);
        console.error('[PhishGuard] Error details:', error.message);
        return false;
    }
}

async function loadVocab() {
    try {
        const vocabUrl = chrome.runtime.getURL('models/vocabulary.json');
        const vocabResponse = await fetch(vocabUrl);
        const vocabData = await vocabResponse.json();
        vocab = vocabData.char_to_idx || vocabData;
        console.log('[PhishGuard] Vocabulary loaded:', Object.keys(vocab).length, 'entries');
        return true;
    } catch (error) {
        console.error('[PhishGuard] Vocab load error:', error);
        return false;
    }
}

async function checkCurrentURL() {
    // Check if extension is active
    const isActive = await loadExtensionState();
    if (!isActive) {
        showInactiveState();
        return;
    }
    
    showLoading();
    
    try {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        let urlToCheck = tab.url;
        let existingConfidence = null;
        
        // If on warning page, extract the phishing URL and confidence from query params
        if (tab.url.includes('warning.html')) {
            const warningUrl = new URL(tab.url);
            const phishingUrl = warningUrl.searchParams.get('url');
            const confidenceParam = warningUrl.searchParams.get('confidence');
            
            if (phishingUrl) {
                urlToCheck = decodeURIComponent(phishingUrl);
                console.log('[PhishGuard] Warning page detected, checking phishing URL:', urlToCheck);
            }
            
            if (confidenceParam) {
                existingConfidence = parseFloat(confidenceParam);
                console.log('[PhishGuard] Using existing confidence from warning page:', existingConfidence);
            }
        }
        
        const fullUrl = urlToCheck;
        document.getElementById('current-url-loading').textContent = fullUrl.length > 50 ? fullUrl.substring(0, 50) + '...' : fullUrl;
        
        // Wait for TensorFlow
        console.log('[PhishGuard] Waiting for TensorFlow...');
        for (let i = 0; i < 30; i++) {
            if (typeof tf !== 'undefined') {
                console.log('[PhishGuard] TensorFlow ready');
                break;
            }
            await new Promise(r => setTimeout(r, 100));
        }
        
        if (typeof tf === 'undefined') {
            hideAllStates();
            alert('ERROR: TensorFlow.js not loaded');
            return;
        }
        
        // Load model and vocab
        if (!model) {
            console.log('[PhishGuard] Loading model...');
            const modelLoaded = await loadModelFromJSON();
            if (!modelLoaded) {
                hideAllStates();
                alert('ERROR: Could not load model');
                return;
            }
        }
        
        if (!vocab) {
            console.log('[PhishGuard] Loading vocabulary...');
            const vocabLoaded = await loadVocab();
            if (!vocabLoaded) {
                hideAllStates();
                alert('ERROR: Could not load vocabulary');
                return;
            }
        }
        
        // Predict (or use existing confidence from warning page)
        let confidence;
        let time = 0;
        
        if (existingConfidence !== null) {
            // Use confidence from warning page - don't recalculate!
            confidence = existingConfidence;
            console.log('[PhishGuard] Using confidence from warning page:', confidence);
        } else {
            // Calculate fresh prediction
            console.log('[PhishGuard] Making prediction for:', fullUrl);
            const startTime = performance.now();
            confidence = await predictURL(fullUrl);
            const endTime = performance.now();
            time = Math.round(endTime - startTime);
        }
        
        if (confidence === null) {
            hideAllStates();
            alert('ERROR: Prediction failed');
            return;
        }
        
        console.log('[PhishGuard] Original ML Confidence:', confidence);
        
        // Perform SSL check
        const hasHTTPS = fullUrl.startsWith('https://');
        const sslCheck = {
            hasHTTPS,
            secure: hasHTTPS,
            riskScore: hasHTTPS ? 0 : 25,
            message: hasHTTPS ? 'Secure HTTPS connection' : 'Insecure HTTP connection'
        };
        
        // Combine risk scores (same logic as background.js)
        // Start with ML confidence (0-1 scale)
        let totalRiskScore = confidence * 100; // Convert to 0-100
        
        // Add SSL penalty
        totalRiskScore += sslCheck.riskScore;
        
        // Cap at 100
        totalRiskScore = Math.min(totalRiskScore, 100);
        
        // Convert back to 0-1 probability
        const adjustedConfidence = totalRiskScore / 100;
        
        // Recalculate risk level using adjusted confidence
        const adjustedRiskLevel = mapProbabilityToRiskLevel(adjustedConfidence);
        
        console.log('[PhishGuard] Adjusted Confidence:', adjustedConfidence);
        console.log('[PhishGuard] Risk Level:', adjustedRiskLevel);
        
        const heuristicChecks = {
            ssl: sslCheck
        };
        
        // Check if URL is in ignored list
        const ignoredUrls = await loadIgnoredUrls();
        const isIgnored = isUrlIgnored(fullUrl, ignoredUrls);
        
        if (isIgnored) {
            console.log('[PhishGuard] RESULT: 🟢 SAFE (URL is in ignored list)');
            showSafeState(fullUrl, adjustedConfidence, time, heuristicChecks);
            return;
        }
        
        // ========== RISK-BASED DETECTION (MATCHES BACKGROUND.JS) ==========
        // Use 70% threshold (same as background.js) - Block if 70%+ suspicious
        // This matches the actual blocking logic in background.js
        
        if (adjustedConfidence > 0.70) {
            // Phishing detected (70%+ suspicious)
            console.log('[PhishGuard] RESULT: 🔴 PHISHING DETECTED (adjusted confidence ' + adjustedConfidence.toFixed(4) + ' > 0.70)');
            showDangerousState(fullUrl, adjustedConfidence, heuristicChecks);
        } else {
            // Safe (below 70% threshold)
            console.log('[PhishGuard] RESULT: 🟢 SAFE (adjusted confidence ' + adjustedConfidence.toFixed(4) + ' ≤ 0.70)');
            showSafeState(fullUrl, adjustedConfidence, time, heuristicChecks);
        }
        
    } catch (error) {
        console.error('[PhishGuard] Error:', error);
        hideAllStates();
        alert('ERROR: ' + error.message);
    }
}

function closePopup() {
    window.close();
}

// ============================================================================
// EXTENSION STATE MANAGEMENT (ACTIVE/INACTIVE)
// ============================================================================

async function loadExtensionState() {
    return new Promise((resolve) => {
        chrome.storage.local.get(['extensionActive'], (result) => {
            // Default to inactive (false) if not set
            const isActive = result.extensionActive !== undefined ? result.extensionActive : false;
            resolve(isActive);
        });
    });
}

async function saveExtensionState(isActive) {
    return new Promise((resolve) => {
        chrome.storage.local.set({ extensionActive: isActive }, () => {
            resolve();
        });
    });
}

async function initializeExtensionState() {
    const isActive = await loadExtensionState();
    extensionToggle.checked = isActive;
    updateExtensionStatusLabel(isActive);
    
    // Show inactive state if extension is disabled
    if (!isActive) {
        showInactiveState();
    }
}

function updateExtensionStatusLabel(isActive) {
    if (extensionStatusLabel) {
        extensionStatusLabel.textContent = isActive ? 'Active' : 'Inactive';
    }
}

function showInactiveState() {
    hideAllStates();
    inactiveState.style.display = 'block';
}

function initializeDarkMode() {
    const hasChromeSync = typeof chrome !== 'undefined' && chrome.storage?.sync;
    if (hasChromeSync) {
        chrome.storage.sync.get('darkMode', (result) => {
            const isDarkMode = result?.darkMode || false;
            darkModeToggle.checked = isDarkMode;
            if (isDarkMode) {
                document.body.classList.add('dark-mode');
            }
        });
    } else {
        // Fallback to localStorage
        const isDarkMode = localStorage.getItem('darkMode') === 'true';
        darkModeToggle.checked = isDarkMode;
        if (isDarkMode) {
            document.body.classList.add('dark-mode');
        }
    }
}

function initializeInfoToggles() {
    document.querySelectorAll('.state').forEach((state) => {
        const panel = state.querySelector('.more-info');
        const toggle = state.querySelector('.info-toggle');
        if (panel && toggle) {
            panel.style.display = 'none';
            toggle.textContent = 'More info';
            toggle.addEventListener('click', () => {
                const isHidden = panel.style.display === 'none';
                panel.style.display = isHidden ? 'block' : 'none';
                toggle.textContent = isHidden ? 'Less info' : 'More info';
            });
        }
    });
}

darkModeToggle.addEventListener('change', () => {
    const isDarkMode = darkModeToggle.checked;
    
    const hasChromeSync = typeof chrome !== 'undefined' && chrome.storage?.sync;
    if (hasChromeSync) {
        chrome.storage.sync.set({ darkMode: isDarkMode });
    } else {
        // Fallback to localStorage
        localStorage.setItem('darkMode', isDarkMode);
    }
    
    if (isDarkMode) {
        document.body.classList.add('dark-mode');
    } else {
        document.body.classList.remove('dark-mode');
    }
});

// Extension toggle event listener
extensionToggle.addEventListener('change', async () => {
    const isActive = extensionToggle.checked;
    await saveExtensionState(isActive);
    updateExtensionStatusLabel(isActive);
    
    if (isActive) {
        // Extension activated - check current URL
        checkCurrentURL();
    } else {
        // Extension deactivated - show inactive state
        showInactiveState();
    }
});

closeBtn.addEventListener('click', closePopup);

// Take me away button for phishing detection
const takeMeAwayBtn = document.getElementById('take-me-away-btn');
if (takeMeAwayBtn) {
    takeMeAwayBtn.addEventListener('click', async () => {
        console.log('[PhishGuard] Take me away clicked');
        
        // Get the phishing URL from the current tab
        let phishingUrl = null;
        
        try {
            const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
            let urlToCheck = tab.url;
            
            // If on warning page, extract the phishing URL from query params
            if (tab.url.includes('warning.html')) {
                const warningUrl = new URL(tab.url);
                const phishingUrlParam = warningUrl.searchParams.get('url');
                if (phishingUrlParam) {
                    urlToCheck = decodeURIComponent(phishingUrlParam);
                }
            }
            
            phishingUrl = urlToCheck;
        } catch (error) {
            console.error('[PhishGuard] Could not get URL:', error);
        }
        
        // Add URL to blacklist if we have it
        if (phishingUrl && phishingUrl.trim().length > 0) {
            console.log('[PhishGuard] Adding URL to blacklist:', phishingUrl);
            chrome.runtime.sendMessage({
                type: 'ADD_TO_BLACKLIST',
                url: phishingUrl
            }, (response) => {
                if (response && response.success) {
                    console.log('[PhishGuard] ✅ URL added to blacklist:', response.message);
                } else {
                    console.warn('[PhishGuard] Failed to add URL to blacklist');
                }
                // Redirect to Google regardless of blacklist result
                chrome.tabs.update({ url: 'https://www.google.com/' });
            });
        } else {
            // No URL to add, just redirect
            chrome.tabs.update({ url: 'https://www.google.com/' });
        }
    });
}

// ============================================================================
// IGNORED URLS MANAGER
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

function isUrlIgnored(url, ignoredUrls) {
    const urlDomainPath = getDomainAndPath(url);
    return ignoredUrls.some(ignoredUrl => {
        const ignoredDomainPath = getDomainAndPath(ignoredUrl);
        return urlDomainPath === ignoredDomainPath;
    });
}

async function loadIgnoredUrls() {
    return new Promise((resolve) => {
        chrome.storage.local.get(['ignoredUrls'], (result) => {
            resolve(result.ignoredUrls || []);
        });
    });
}

async function saveIgnoredUrls(urls) {
    return new Promise((resolve) => {
        chrome.storage.local.set({ ignoredUrls: urls }, () => {
            resolve();
        });
    });
}

async function displayIgnoredUrls() {
    const ignoredUrls = await loadIgnoredUrls();
    
    ignoredUrlsList.innerHTML = '';
    
    if (ignoredUrls.length === 0) {
        noIgnoredUrls.style.display = 'block';
        ignoredUrlsList.style.display = 'none';
    } else {
        noIgnoredUrls.style.display = 'none';
        ignoredUrlsList.style.display = 'flex';
        
        ignoredUrls.forEach((url, index) => {
            const item = document.createElement('div');
            item.className = 'ignored-url-item';
            
            const urlText = document.createElement('span');
            urlText.className = 'ignored-url-text';
            urlText.textContent = url;
            urlText.title = url;
            
            const removeBtn = document.createElement('button');
            removeBtn.className = 'remove-url-btn';
            removeBtn.textContent = 'Remove';
            removeBtn.onclick = () => removeIgnoredUrl(index);
            
            item.appendChild(urlText);
            item.appendChild(removeBtn);
            ignoredUrlsList.appendChild(item);
        });
    }
}

async function removeIgnoredUrl(index) {
    const ignoredUrls = await loadIgnoredUrls();
    ignoredUrls.splice(index, 1);
    await saveIgnoredUrls(ignoredUrls);
    await displayIgnoredUrls();
    console.log('[PhishGuard] Removed ignored URL at index', index);
}

async function clearAllIgnoredUrls() {
    if (confirm('Remove all ignored URLs?')) {
        await saveIgnoredUrls([]);
        await displayIgnoredUrls();
        console.log('[PhishGuard] Cleared all ignored URLs');
    }
}

// Open modal
ignoredItemsBtn.addEventListener('click', async () => {
    await displayIgnoredUrls();
    ignoredUrlsModal.style.display = 'flex';
});

// Close modal
modalCloseBtn.addEventListener('click', () => {
    ignoredUrlsModal.style.display = 'none';
});

// Close modal when clicking outside
ignoredUrlsModal.addEventListener('click', (e) => {
    if (e.target === ignoredUrlsModal) {
        ignoredUrlsModal.style.display = 'none';
    }
});

// Clear all button
clearAllBtn.addEventListener('click', clearAllIgnoredUrls);

document.addEventListener('DOMContentLoaded', async () => {
    initializeDarkMode();
    await initializeExtensionState();
    initializeInfoToggles();
    
    // Only check URL if extension is active
    const isActive = await loadExtensionState();
    if (isActive) {
        setTimeout(() => {
            checkCurrentURL();
        }, 2000);
    }
});
