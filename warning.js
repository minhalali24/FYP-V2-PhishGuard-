// PhishGuard AI - Warning Page Handler

console.log('[PhishGuard] Warning page loaded');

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
// SYNC DARK MODE WITH EXTENSION
// ============================================================================

function syncDarkMode() {
    return new Promise((resolve) => {
        if (chrome && chrome.storage && chrome.storage.sync) {
            chrome.storage.sync.get('darkMode', (result) => {
                const isDarkMode = result.darkMode !== false; // Default to dark mode
                console.log('[PhishGuard] Dark mode from storage:', isDarkMode);
                
                if (isDarkMode) {
                    document.body.classList.add('dark-mode');
                    document.documentElement.style.colorScheme = 'dark';
                } else {
                    document.body.classList.remove('dark-mode');
                    document.documentElement.style.colorScheme = 'light';
                }
                resolve();
            });
        } else {
            // Fallback to system preference
            const prefersDarkMode = window.matchMedia('(prefers-color-scheme: dark)').matches;
            console.log('[PhishGuard] Using system dark mode preference:', prefersDarkMode);
            
            if (prefersDarkMode) {
                document.body.classList.add('dark-mode');
                document.documentElement.style.colorScheme = 'dark';
            } else {
                document.body.classList.remove('dark-mode');
                document.documentElement.style.colorScheme = 'light';
            }
            resolve();
        }
    });
}

// ============================================================================
// GET URL PARAMETERS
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

function getQueryParam(param) {
    const urlParams = new URLSearchParams(window.location.search);
    return urlParams.get(param);
}

// ============================================================================
// URL ANALYSIS - DETERMINE THREAT TYPE
// ============================================================================

function analyzeUrlThreatType(url) {
    /**
     * Analyzes a URL to determine what type of threat it represents.
     * Returns an array of threat categories: 'payment', 'login', 'personal', 'banking', 'social'
     * 
     * @param {string} url - The URL to analyze
     * @returns {Array<string>} Array of threat types detected
     */
    if (!url) return ['personal', 'login', 'payment']; // Default warnings
    
    const urlLower = url.toLowerCase();
    const threatTypes = [];
    
    // Payment-related keywords
    const paymentKeywords = [
        'payment', 'pay', 'checkout', 'cart', 'billing', 'invoice', 'purchase',
        'transaction', 'credit-card', 'debit', 'stripe', 'paypal', 'venmo',
        'square', 'squareup', 'cashapp', 'zelle', 'wire-transfer', 'transfer',
        'refund', 'charge', 'subscription', 'renewal', 'upgrade', 'premium'
    ];
    
    // Login/authentication keywords
    const loginKeywords = [
        'login', 'signin', 'sign-in', 'authenticate', 'auth', 'password',
        'credential', 'account', 'verify', 'verification', 'two-factor',
        '2fa', 'mfa', 'otp', 'security-code', 'access', 'sign-on', 'logon',
        'identity', 'session', 'token', 'reset-password', 'forgot-password',
        'change-password', 'update-password'
    ];
    
    // Banking/financial keywords
    const bankingKeywords = [
        'bank', 'banking', 'chase', 'wells-fargo', 'bank-of-america', 'citi',
        'capital-one', 'usaa', 'pnc', 'td-bank', 'hsbc', 'barclays', 'santander',
        'credit-union', 'savings', 'checking', 'account-balance', 'statement',
        'transfer-funds', 'wire', 'ach', 'routing-number', 'account-number'
    ];
    
    // Personal information keywords
    const personalInfoKeywords = [
        'profile', 'personal', 'information', 'ssn', 'social-security',
        'date-of-birth', 'dob', 'address', 'phone', 'email', 'name',
        'driver-license', 'passport', 'tax-id', 'ein', 'identity-theft',
        'update-info', 'change-address', 'verify-identity'
    ];
    
    // Social media keywords
    const socialKeywords = [
        'facebook', 'instagram', 'twitter', 'linkedin', 'snapchat', 'tiktok',
        'whatsapp', 'telegram', 'discord', 'reddit', 'pinterest', 'youtube',
        'social', 'connect', 'friend-request', 'message', 'notification'
    ];
    
    // Check for payment-related threats
    if (paymentKeywords.some(keyword => urlLower.includes(keyword))) {
        threatTypes.push('payment');
    }
    
    // Check for login/authentication threats
    if (loginKeywords.some(keyword => urlLower.includes(keyword))) {
        threatTypes.push('login');
    }
    
    // Check for banking threats
    if (bankingKeywords.some(keyword => urlLower.includes(keyword))) {
        threatTypes.push('banking');
    }
    
    // Check for personal information threats
    if (personalInfoKeywords.some(keyword => urlLower.includes(keyword))) {
        threatTypes.push('personal');
    }
    
    // Check for social media threats
    if (socialKeywords.some(keyword => urlLower.includes(keyword))) {
        threatTypes.push('social');
    }
    
    // If no specific threats detected, return default warnings
    if (threatTypes.length === 0) {
        return ['personal', 'login', 'payment'];
    }
    
    // Prioritize: banking > payment > login > personal > social
    const priority = ['banking', 'payment', 'login', 'personal', 'social'];
    threatTypes.sort((a, b) => {
        const aIndex = priority.indexOf(a);
        const bIndex = priority.indexOf(b);
        return (aIndex === -1 ? 999 : aIndex) - (bIndex === -1 ? 999 : bIndex);
    });
    
    // Return top 3 most relevant threats
    return threatTypes.slice(0, 3);
}

function getWarningMessages(threatTypes) {
    /**
     * Returns warning messages based on threat types.
     * 
     * @param {Array<string>} threatTypes - Array of threat type strings
     * @returns {Array<string>} Array of warning messages
     */
    const warningMap = {
        'payment': "Don't make payments",
        'login': "Don't enter passwords",
        'banking': "Don't access banking info",
        'personal': "Don't enter personal info",
        'social': "Don't share social media credentials"
    };
    
    // If no specific threats, return default warnings
    if (!threatTypes || threatTypes.length === 0) {
        return [
            "Don't enter personal info",
            "Don't enter passwords",
            "Don't make payments"
        ];
    }
    
    // Get unique warnings (avoid duplicates)
    const warnings = [];
    const seen = new Set();
    
    for (const threatType of threatTypes) {
        if (warningMap[threatType] && !seen.has(warningMap[threatType])) {
            warnings.push(warningMap[threatType]);
            seen.add(warningMap[threatType]);
        }
    }
    
    // Fill with defaults if we don't have 3 warnings
    const defaults = [
        "Don't enter personal info",
        "Don't enter passwords",
        "Don't make payments"
    ];
    
    for (const defaultWarning of defaults) {
        if (warnings.length < 3 && !seen.has(defaultWarning)) {
            warnings.push(defaultWarning);
            seen.add(defaultWarning);
        }
    }
    
    return warnings.slice(0, 3); // Return max 3 warnings
}

function displayDynamicWarnings(url) {
    /**
     * Analyzes the URL and displays relevant warnings.
     * 
     * @param {string} url - The phishing URL
     */
    const threatTypes = analyzeUrlThreatType(url);
    const warnings = getWarningMessages(threatTypes);
    
    const checklistContainer = document.getElementById('warning-checklist');
    if (!checklistContainer) {
        console.error('[PhishGuard] Warning checklist container not found');
        return;
    }
    
    // Clear existing warnings
    checklistContainer.innerHTML = '';
    
    // Add dynamic warnings
    warnings.forEach(warning => {
        const warningItem = document.createElement('div');
        warningItem.className = 'check-item';
        warningItem.textContent = '✕ ' + warning;
        checklistContainer.appendChild(warningItem);
    });
    
    console.log('[PhishGuard] Dynamic warnings displayed:', warnings);
    console.log('[PhishGuard] Detected threat types:', threatTypes);
}

// ============================================================================
// INITIALIZE WARNING PAGE
// ============================================================================

document.addEventListener('DOMContentLoaded', function() {
    console.log('[PhishGuard] Initializing warning page');
    
    // Check if extension is active - if not, redirect to original URL
    const phishingUrl = getQueryParam('url');
    const decodedUrl = phishingUrl ? decodeURIComponent(phishingUrl) : null;
    
    // First, check if extension is enabled
    chrome.storage.local.get(['extensionEnabled'], (result) => {
        const isExtensionEnabled = result?.extensionEnabled !== false; // Default to true
        
        if (!isExtensionEnabled) {
            console.log('[PhishGuard] Extension is inactive, redirecting away from warning page');
            // If we have the original URL, redirect to it; otherwise redirect to a safe page
            if (decodedUrl) {
                window.location.href = decodedUrl;
            } else {
                window.location.href = 'https://www.google.com';
            }
            return; // Exit early, don't show warning page
        }
        
        // Extension is active, continue with normal warning page initialization
        initializeWarningPage(decodedUrl);
    });
});

// ============================================================================
// WARNING PAGE INITIALIZATION (only called when extension is active)
// ============================================================================

function initializeWarningPage(decodedUrl) {
    // DEBUG: Capture ALL clicks on the page
    document.addEventListener('click', function(e) {
        console.log('[PhishGuard] 📍 GLOBAL CLICK DETECTED on:', e.target.id, e.target.className);
    }, true);  // Use capture phase
    
    // Sync dark mode with extension (now async/promise)
    syncDarkMode().then(() => {
        console.log('[PhishGuard] Dark mode applied');
    });
    
    const phishingUrl = getQueryParam('url');
    const confidence = getQueryParam('confidence');
    const riskLevel = getQueryParam('riskLevel');
    const domainAge = getQueryParam('domainAge');
    const domainCreated = getQueryParam('domainCreated');
    const sslSecure = getQueryParam('sslSecure');
    const sslMessage = getQueryParam('sslMessage');
    
    if (decodedUrl) {
        console.log('[PhishGuard] Phishing URL:', decodedUrl);
    } else {
        console.warn('[PhishGuard] No phishing URL provided in warning page');
    }
    
    if (confidence) {
        // Display the confidence percentage
        const confidenceDisplay = document.getElementById('confidence-display');
        if (confidenceDisplay) {
            const percentageStr = (parseFloat(confidence) * 100).toFixed(1);
            confidenceDisplay.textContent = percentageStr + '%';
            console.log('[PhishGuard] Detection confidence:', percentageStr + '%');
        }
        
        // Display risk level
        const riskDisplay = document.getElementById('risk-display');
        if (riskDisplay) {
            const probabilityValue = parseFloat(confidence);
            const riskLevelText = riskLevel || mapProbabilityToRiskLevel(probabilityValue);
            riskDisplay.textContent = riskLevelText.toUpperCase();
            riskDisplay.className = 'threat-' + riskLevelText.toLowerCase();
            console.log('[PhishGuard] Risk level:', riskLevelText);
        }
    }
    
    // ============================================================================
    // DISPLAY DOMAIN AGE
    // ============================================================================
    
    if (domainAge && domainAge !== 'null' && domainAge !== 'undefined') {
        const domainAgeSection = document.getElementById('domain-age-section');
        const domainAgeValue = document.getElementById('domain-age-value');
        const domainAgeExplanation = document.getElementById('domain-age-explanation');
        
        if (domainAgeSection && domainAgeValue && domainAgeExplanation) {
            const ageInDays = parseInt(domainAge);
            
            // Show section
            domainAgeSection.style.display = 'block';
            
            // Display age
            if (ageInDays < 30) {
                domainAgeValue.textContent = `${ageInDays} days old 🚩`;
                domainAgeSection.classList.add('danger');
                domainAgeExplanation.textContent = 
                    '⚠️ WARNING: This domain was registered less than 30 days ago. ' +
                    'Newly registered domains are commonly used in phishing attacks.';
            } else if (ageInDays < 90) {
                domainAgeValue.textContent = `${ageInDays} days old`;
                domainAgeSection.classList.add('warning');
                domainAgeExplanation.textContent = 
                    '⚠️ This domain is less than 90 days old. Exercise caution.';
            } else if (ageInDays < 365) {
                domainAgeValue.textContent = `${ageInDays} days old (${Math.floor(ageInDays / 30)} months)`;
                domainAgeExplanation.textContent = 
                    'Domain is less than 1 year old.';
            } else {
                const years = Math.floor(ageInDays / 365);
                domainAgeValue.textContent = `${years} year${years > 1 ? 's' : ''} old`;
                domainAgeExplanation.textContent = 
                    'Domain has been registered for over a year.';
            }
            
            if (domainCreated && domainCreated !== 'null') {
                const createdDate = new Date(domainCreated);
                domainAgeExplanation.textContent += ` (Created: ${createdDate.toLocaleDateString()})`;
            }
            
            console.log('[PhishGuard] Domain age displayed:', ageInDays, 'days');
        }
    }
    
    // ============================================================================
    // DISPLAY SSL STATUS
    // ============================================================================
    
    const sslSection = document.getElementById('ssl-section');
    const sslValue = document.getElementById('ssl-value');
    const sslExplanation = document.getElementById('ssl-explanation');
    
    if (sslSection && sslValue && sslExplanation) {
        let isSecure = false;
        let sslStatusMessage = '';
        
        // Check if SSL info was passed in URL params
        if (sslSecure && sslSecure !== 'null' && sslSecure !== 'undefined') {
            isSecure = sslSecure === 'true';
            sslStatusMessage = sslMessage || (isSecure ? 'Secure HTTPS connection detected.' : 'Insecure HTTP connection. Data can be intercepted.');
        } else if (decodedUrl) {
            // Fallback: Check URL directly if params not provided
            isSecure = decodedUrl.startsWith('https://');
            sslStatusMessage = isSecure ? 'Secure HTTPS connection detected.' : 'Insecure HTTP connection. Data can be intercepted.';
            console.log('[PhishGuard] SSL info not in params, checking URL directly:', isSecure ? 'HTTPS' : 'HTTP');
        } else {
            // No URL available, default to showing as insecure
            isSecure = false;
            sslStatusMessage = 'SSL status unknown.';
        }
        
        if (isSecure) {
            sslValue.innerHTML = 'Valid ✅';
            sslExplanation.textContent = sslStatusMessage;
        } else {
            sslValue.innerHTML = 'Invalid ❌';
            sslSection.classList.add('danger');
            sslExplanation.textContent = '⚠️ WARNING: ' + sslStatusMessage;
        }
        
        console.log('[PhishGuard] SSL status displayed:', isSecure ? 'Secure' : 'Insecure');
    }
    
    // Display dynamic warnings based on URL analysis
    if (decodedUrl) {
        displayDynamicWarnings(decodedUrl);
    } else {
        // Fallback to default warnings if no URL provided
        displayDynamicWarnings(null);
    }
    
    // Setup button listeners with decoded URL
    setupButtons(decodedUrl);
    
    // Prevent history navigation back to phishing site
    window.history.pushState(null, null, window.location.href);
    
    // Monitor extension state - if it becomes inactive, redirect away
    monitorExtensionState(decodedUrl);
}

// ============================================================================
// BUTTON HANDLERS
// ============================================================================

function setupButtons(phishingUrl) {
    console.log('[PhishGuard] Setting up buttons...');
    console.log('[PhishGuard] phishingUrl:', phishingUrl);
    
    // "Take me to safety" button
    const safeButton = document.getElementById('safe-button');
    if (safeButton) {
        safeButton.addEventListener('click', function(e) {
            console.log('[PhishGuard] Safe button clicked');
            e.preventDefault();
            
            // Add URL to blacklist before redirecting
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
                    window.location.href = 'https://www.google.com/';
                });
            } else {
                // No URL to add, just redirect
                window.location.href = 'https://www.google.com/';
            }
        });
        console.log('[PhishGuard] Safe button ready');
    }
    
    // "Continue anyway" button - SAME METHOD AS SAFE BUTTON
    const continueButton = document.getElementById('continue-button');
    if (continueButton) {
        continueButton.addEventListener('click', function(e) {
            console.log('[PhishGuard] ✅ CONTINUE BUTTON CLICKED');
            console.log('[PhishGuard] phishingUrl:', phishingUrl);
            
            e.preventDefault();
            
            if (phishingUrl && phishingUrl.trim().length > 0) {
                // Extract domain + path only (no query params)
                const domainAndPath = getDomainAndPath(phishingUrl);
                console.log('[PhishGuard] Ignoring domain+path:', domainAndPath);
                
                // Add domain+path to ignored list to prevent infinite loop
                chrome.storage.local.get(['ignoredUrls'], function(result) {
                    const ignoredUrls = result.ignoredUrls || [];
                    if (!ignoredUrls.includes(domainAndPath)) {
                        ignoredUrls.push(domainAndPath);
                        chrome.storage.local.set({ ignoredUrls: ignoredUrls }, function() {
                            console.log('[PhishGuard] Domain+path added to ignored list:', domainAndPath);
                            // Now redirect to the URL
                            window.location.href = phishingUrl;
                        });
                    } else {
                        console.log('[PhishGuard] Domain+path already in ignored list');
                        window.location.href = phishingUrl;
                    }
                });
            } else {
                console.error('[PhishGuard] No phishingUrl provided');
            }
        });
        console.log('[PhishGuard] Continue button ready');
    } else {
        console.error('[PhishGuard] Continue button not found');
    }
}

// ============================================================================
// MONITOR EXTENSION STATE - Redirect if extension becomes inactive
// ============================================================================

function monitorExtensionState(originalUrl) {
    // Check extension state periodically
    const checkInterval = setInterval(() => {
        chrome.storage.local.get(['extensionEnabled'], (result) => {
            const isExtensionEnabled = result?.extensionEnabled !== false;
            
            if (!isExtensionEnabled) {
                console.log('[PhishGuard] Extension became inactive, redirecting away from warning page');
                clearInterval(checkInterval);
                
                // Redirect to original URL if available, otherwise to a safe page
                if (originalUrl) {
                    window.location.href = originalUrl;
                } else {
                    window.location.href = 'https://www.google.com';
                }
            }
        });
    }, 1000); // Check every second
    
    // Also listen for storage changes in real-time
    chrome.storage.onChanged.addListener((changes, areaName) => {
        if (areaName === 'local' && changes.extensionEnabled) {
            const isEnabled = changes.extensionEnabled.newValue !== false;
            
            if (!isEnabled) {
                console.log('[PhishGuard] Extension state changed to inactive, redirecting away');
                clearInterval(checkInterval);
                
                // Redirect to original URL if available, otherwise to a safe page
                if (originalUrl) {
                    window.location.href = originalUrl;
                } else {
                    window.location.href = 'https://www.google.com';
                }
            }
        }
    });
}

// ============================================================================
// HISTORY MANAGEMENT - Prevent going back to phishing
// ============================================================================

// Replace the current history entry to prevent back navigation to phishing
window.addEventListener('load', function() {
    window.history.replaceState(null, null, window.location.href);
});

// If user tries to go back, redirect to safety
window.addEventListener('popstate', function(e) {
    console.log('[PhishGuard] User attempted to go back');
    window.location.href = 'https://www.google.com/';
});

// ============================================================================
// KEYBOARD SHORTCUTS
// ============================================================================

document.addEventListener('keydown', function(event) {
    // ESC key = Take me to safety (quick escape)
    if (event.key === 'Escape') {
        console.log('[PhishGuard] ESC pressed - redirecting to safety');
        event.preventDefault();
        
        // Get phishing URL from query params
        const phishingUrl = getQueryParam('url');
        const decodedUrl = phishingUrl ? decodeURIComponent(phishingUrl) : null;
        
        // Add URL to blacklist if available
        if (decodedUrl && decodedUrl.trim().length > 0) {
            console.log('[PhishGuard] Adding URL to blacklist (ESC):', decodedUrl);
            chrome.runtime.sendMessage({
                type: 'ADD_TO_BLACKLIST',
                url: decodedUrl
            }, (response) => {
                if (response && response.success) {
                    console.log('[PhishGuard] ✅ URL added to blacklist:', response.message);
                } else {
                    console.warn('[PhishGuard] Failed to add URL to blacklist');
                }
                // Redirect to Google regardless of blacklist result
                window.location.href = 'https://www.google.com/';
            });
        } else {
            // No URL to add, just redirect
            window.location.href = 'https://www.google.com/';
        }
    }
    
    // ENTER key = Submit (browser default, don't override)
});

// ============================================================================
// ANALYTICS / LOGGING
// ============================================================================

// Log that warning page was displayed
console.log('[PhishGuard] ⚠️ Warning page displayed to user');
console.log('[PhishGuard] User options:');
console.log('  1. Click "Take me to safety" → Google.com');
console.log('  2. Click "Continue anyway" → Original phishing URL');
console.log('  3. Press ESC → Google.com');
console.log('  4. Close tab (safest option)');

// Send warning display event to background
chrome.runtime.sendMessage({
    type: 'PHISHING_WARNING_DISPLAYED',
    timestamp: new Date().toISOString()
}).catch(error => {
    // Background might not be listening, that's okay
    console.log('[PhishGuard] Could not send message to background:', error);
});
