// PhishGuard - Local Blacklist Module
// Check blacklist first, then run Deep Learning model

class LocalBlacklist {
    constructor() {
        this.blacklistedDomains = new Set();
        this.blacklistedUrls = new Set();
        this.lastUpdate = null;
        this.initialized = false;
    }

    /**
     * Initialize blacklist from local storage (starts empty, grows dynamically from user confirmations)
     */
    async initialize() {
        try {
            // Try to load from local storage first
            const stored = await this.loadFromStorage();
            
            if (stored && stored.domains && stored.urls) {
                this.blacklistedDomains = new Set(stored.domains);
                this.blacklistedUrls = new Set(stored.urls);
                this.lastUpdate = stored.lastUpdate;
                console.log(`[PhishGuard] Dynamic blacklist loaded: ${this.blacklistedDomains.size} domains, ${this.blacklistedUrls.size} URLs (learned from model detections)`);
            } else {
                // Start with empty blacklist - will grow as users confirm phishing URLs
                this.blacklistedDomains = new Set();
                this.blacklistedUrls = new Set();
                this.lastUpdate = new Date().toISOString();
                await this.saveToStorage();
                console.log(`[PhishGuard] Dynamic blacklist initialized (empty - will learn from user confirmations)`);
            }
            
            this.initialized = true;
            return true;
        } catch (error) {
            console.error('[PhishGuard] Failed to initialize blacklist:', error);
            // Continue with empty blacklist
            this.blacklistedDomains = new Set();
            this.blacklistedUrls = new Set();
            this.lastUpdate = new Date().toISOString();
            this.initialized = true;
            return false;
        }
    }

    /**
     * Load blacklist from Chrome storage
     */
    async loadFromStorage() {
        return new Promise((resolve) => {
            chrome.storage.local.get(['phishguard_blacklist'], (result) => {
                resolve(result.phishguard_blacklist || null);
            });
        });
    }

    /**
     * Load default blacklist (shipped with extension)
     * REMOVED - We now use dynamic learning from user confirmations
     * Blacklist starts empty and learns when users click "Take me away"
     */
    async loadDefaultBlacklist() {
        // NO LONGER LOADING DEFAULT BLACKLIST
        // Blacklist now starts empty and learns when users click "Take me away"
        this.blacklistedDomains = new Set();
        this.blacklistedUrls = new Set();
        this.lastUpdate = new Date().toISOString();
        await this.saveToStorage();
        console.log(`[PhishGuard] Dynamic learning mode - starting with empty blacklist`);
    }

    /**
     * Save blacklist to Chrome storage
     */
    async saveToStorage() {
        return new Promise((resolve) => {
            const data = {
                domains: Array.from(this.blacklistedDomains),
                urls: Array.from(this.blacklistedUrls),
                lastUpdate: this.lastUpdate
            };
            
            chrome.storage.local.set({ 'phishguard_blacklist': data }, () => {
                resolve();
            });
        });
    }

    /**
     * Check if URL is in blacklist
     * Returns: { found: boolean, source: string, message: string }
     */
    checkUrl(url) {
        if (!this.initialized) {
            return { found: false, source: null, message: 'Blacklist not initialized' };
        }

        try {
            const urlObj = new URL(url);
            const domain = urlObj.hostname.toLowerCase();
            const fullUrl = url.toLowerCase();

            // Check 1: Exact URL match
            if (this.blacklistedUrls.has(fullUrl)) {
                return {
                    found: true,
                    source: 'blacklist_url',
                    message: 'Known phishing URL (exact match)',
                    riskLevel: 'Critical',
                    confidence: 1.0
                };
            }

            // Check 2: Domain match
            if (this.blacklistedDomains.has(domain)) {
                return {
                    found: true,
                    source: 'blacklist_domain',
                    message: 'Known phishing domain',
                    riskLevel: 'Critical',
                    confidence: 1.0
                };
            }

            // Check 3: Subdomain match (e.g., phishing.example.com matches example.com)
            const domainParts = domain.split('.');
            for (let i = 1; i < domainParts.length; i++) {
                const parentDomain = domainParts.slice(i).join('.');
                if (this.blacklistedDomains.has(parentDomain)) {
                    return {
                        found: true,
                        source: 'blacklist_parent_domain',
                        message: `Known phishing domain (${parentDomain})`,
                        riskLevel: 'Critical',
                        confidence: 1.0
                    };
                }
            }

            // Not found in blacklist
            return {
                found: false,
                source: null,
                message: 'Not in blacklist - will check with Deep Learning model'
            };

        } catch (error) {
            console.error('[PhishGuard] Error checking blacklist:', error);
            return {
                found: false,
                source: null,
                message: 'Blacklist check failed'
            };
        }
    }

    /**
     * Add URL/domain to blacklist (for user reporting)
     * Returns true if URL was newly added, false if it was already in blacklist
     */
    async addToBlacklist(url) {
        try {
            const urlObj = new URL(url);
            const domain = urlObj.hostname.toLowerCase();
            const fullUrl = url.toLowerCase();
            
            // Check if already in blacklist (prevent duplicates)
            const domainExists = this.blacklistedDomains.has(domain);
            const urlExists = this.blacklistedUrls.has(fullUrl);
            
            if (domainExists || urlExists) {
                console.log(`[PhishGuard] URL already in blacklist (domain: ${domainExists}, url: ${urlExists}): ${domain}`);
                return false; // Already exists, no need to save
            }
            
            // Add to Sets (Sets prevent duplicates automatically)
            this.blacklistedDomains.add(domain);
            this.blacklistedUrls.add(fullUrl);
            
            // Only save if something new was added
            await this.saveToStorage();
            
            console.log(`[PhishGuard] ✅ Added to blacklist: ${domain} (new entry)`);
            return true;
        } catch (error) {
            console.error('[PhishGuard] Failed to add to blacklist:', error);
            return false;
        }
    }

    /**
     * Update blacklist from external source (optional, for future use)
     * Can be called periodically to fetch updated phishing lists
     */
    async updateFromExternalSource() {
        try {
            // This is optional - can fetch from PhishTank, OpenPhish, etc.
            // For now, we'll keep it simple and use local data
            console.log('[PhishGuard] External update not implemented - using local blacklist');
            return false;
        } catch (error) {
            console.error('[PhishGuard] Failed to update blacklist:', error);
            return false;
        }
    }

    /**
     * Get blacklist statistics
     */
    getStats() {
        return {
            domains: this.blacklistedDomains.size,
            urls: this.blacklistedUrls.size,
            lastUpdate: this.lastUpdate,
            initialized: this.initialized
        };
    }
}

// Export singleton instance
const localBlacklist = new LocalBlacklist();
