const db = require('../config/firebase');

const COLLECTION = 'unsafe_urls';

// UnsafeUrl Model (Firestore)
class UnsafeUrl {
    // Find all with filters and pagination
    static async findAll(filters = {}, pagination = {}) {
        const { search, risk, source, category, page = 1, limit = 20 } = { ...filters, ...pagination };

        try {
            const snapshot = await db.collection(COLLECTION).get();

            let allUrls = [];
            snapshot.forEach(doc => {
                allUrls.push({ id: doc.id, ...doc.data() });
            });

            // Sort by lastSeen descending (default)
            allUrls.sort((a, b) => new Date(b.lastSeen) - new Date(a.lastSeen));

            let filtered = allUrls;

            // Apply filters (In-memory for flexibility)
            if (search) {
                const searchLower = search.toLowerCase();
                filtered = filtered.filter(url =>
                    (url.url && url.url.toLowerCase().includes(searchLower)) ||
                    (url.domain && url.domain.toLowerCase().includes(searchLower))
                );
            }

            if (risk) {
                filtered = filtered.filter(url => url.riskLevel === risk);
            }

            if (source) {
                filtered = filtered.filter(url => url.source === source);
            }

            if (category) {
                filtered = filtered.filter(url => url.category === category);
            }

            const total = filtered.length;
            const startIndex = (page - 1) * limit;
            const endIndex = startIndex + parseInt(limit);
            const data = filtered.slice(startIndex, endIndex);

            return {
                data,
                total,
                page: parseInt(page),
                limit: parseInt(limit),
                totalPages: Math.ceil(total / limit)
            };
        } catch (error) {
            console.error('Error in UnsafeUrl.findAll:', error);
            throw error;
        }
    }

    // Find by ID
    static async findById(id) {
        try {
            const doc = await db.collection(COLLECTION).doc(id).get();
            if (!doc.exists) return null;
            return { id: doc.id, ...doc.data() };
        } catch (error) {
            console.error('Error in UnsafeUrl.findById:', error);
            throw error;
        }
    }

    // Find by URL
    static async findByUrl(urlString) {
        try {
            const snapshot = await db.collection(COLLECTION)
                .where('url', '==', urlString)
                .limit(1)
                .get();

            if (snapshot.empty) return null;
            const doc = snapshot.docs[0];
            return { id: doc.id, ...doc.data() };
        } catch (error) {
            console.error('Error in UnsafeUrl.findByUrl:', error);
            throw error;
        }
    }

    // Create new URL
    static async create(data) {
        const { url, domain, riskScore = 0, riskLevel, category, source = 'manual', notes } = data;

        const newUrl = {
            url,
            domain,
            riskScore,
            riskLevel,
            category,
            source,
            firstDetected: data.firstDetected || new Date().toISOString(),
            lastSeen: new Date().toISOString(),
            notes,
            blockedCount: 0
        };

        try {
            const docRef = await db.collection(COLLECTION).add(newUrl);
            return { id: docRef.id, ...newUrl };
        } catch (error) {
            console.error('Error in UnsafeUrl.create:', error);
            throw error;
        }
    }

    // Update URL
    static async update(id, data) {
        try {
            const docRef = db.collection(COLLECTION).doc(id);
            const doc = await docRef.get();

            if (!doc.exists) return null;

            const updateData = {
                ...data,
                lastSeen: new Date().toISOString()
            };

            await docRef.update(updateData);
            return { id, ...doc.data(), ...updateData };
        } catch (error) {
            console.error('Error in UnsafeUrl.update:', error);
            throw error;
        }
    }

    // Upsert (for external ingestion)
    static async upsert(data) {
        try {
            const existing = await this.findByUrl(data.url);

            if (existing) {
                return await this.update(existing.id, data);
            } else {
                return await this.create(data);
            }
        } catch (error) {
            console.error('Error in UnsafeUrl.upsert:', error);
            throw error;
        }
    }

    // Delete URL
    static async delete(id) {
        try {
            await db.collection(COLLECTION).doc(id).delete();
            return true;
        } catch (error) {
            console.error('Error in UnsafeUrl.delete:', error);
            return false;
        }
    }

    // Get all URL strings for feed (no pagination)
    static async getAllUrlStrings() {
        try {
            const snapshot = await db.collection(COLLECTION).get();
            const urls = [];
            snapshot.forEach(doc => {
                const data = doc.data();
                if (data.url) {
                    urls.push(data.url);
                }
            });
            return urls;
        } catch (error) {
            console.error('Error in UnsafeUrl.getAllUrlStrings:', error);
            throw error;
        }
    }

    // Get statistics
    static async getStats() {
        try {
            const snapshot = await db.collection(COLLECTION).get();
            const urls = [];
            snapshot.forEach(doc => urls.push(doc.data()));

            const total = urls.length;

            const today = new Date().toISOString().split('T')[0];
            const todayCount = urls.filter(url =>
                url.firstDetected && url.firstDetected.split('T')[0] === today
            ).length;

            const domains = new Set(urls.map(url => url.domain));
            const distinctDomains = domains.size;

            const highRiskCount = urls.filter(url => url.riskLevel === 'High').length;

            const riskDistribution = {};
            urls.forEach(url => {
                if (url.riskLevel) {
                    riskDistribution[url.riskLevel] = (riskDistribution[url.riskLevel] || 0) + 1;
                }
            });

            const categoryDistribution = {};
            urls.forEach(url => {
                if (url.category) {
                    categoryDistribution[url.category] = (categoryDistribution[url.category] || 0) + 1;
                }
            });

            // Calculate last 7 days stats
            const last7Days = [];
            for (let i = 6; i >= 0; i--) {
                const d = new Date();
                d.setDate(d.getDate() - i);
                const dateStr = d.toISOString().split('T')[0];

                const count = urls.filter(url =>
                    url.firstDetected && url.firstDetected.split('T')[0] === dateStr
                ).length;

                last7Days.push({ date: dateStr, count });
            }

            return {
                total,
                todayCount,
                distinctDomains,
                highRiskCount,
                riskDistribution: Object.entries(riskDistribution).map(([riskLevel, count]) => ({ riskLevel, count })),
                categoryDistribution: Object.entries(categoryDistribution).map(([category, count]) => ({ category, count })),
                last7Days // Added for chart
            };
        } catch (error) {
            console.error('Error in UnsafeUrl.getStats:', error);
            throw error;
        }
    }

    // Add some initial demo data
    static async initializeDemoData() {
        try {
            const snapshot = await db.collection(COLLECTION).limit(1).get();
            if (snapshot.empty) {
                console.log('Initializing demo data in Firestore...');
                const demoUrls = [
                    { url: 'http://malicious-phishing-site.com/login', domain: 'malicious-phishing-site.com', riskLevel: 'High', riskScore: 0.95, source: 'model', category: 'Phishing', notes: 'Detected by ML model' },
                    { url: 'https://fake-bank-login.net/secure', domain: 'fake-bank-login.net', riskLevel: 'High', riskScore: 0.92, source: 'model', category: 'Phishing', notes: '' },
                    { url: 'http://suspicious-download.org/file.exe', domain: 'suspicious-download.org', riskLevel: 'Medium', riskScore: 0.65, source: 'manual', category: 'Malware', notes: 'Manually added by admin' },
                    { url: 'https://spam-ads-tracker.com/track', domain: 'spam-ads-tracker.com', riskLevel: 'Low', riskScore: 0.35, source: 'model', category: 'Ads', notes: '' },
                    { url: 'http://malware-distribution.xyz/payload', domain: 'malware-distribution.xyz', riskLevel: 'High', riskScore: 0.98, source: 'model', category: 'Malware', notes: '' },
                    { url: 'https://crypto-scam-site.io/invest', domain: 'crypto-scam-site.io', riskLevel: 'High', riskScore: 0.89, source: 'manual', category: 'Phishing', notes: 'Cryptocurrency scam' },
                    { url: 'http://adware-popup.net/ads', domain: 'adware-popup.net', riskLevel: 'Low', riskScore: 0.28, source: 'model', category: 'Ads', notes: '' },
                    { url: 'https://identity-theft-portal.com/verify', domain: 'identity-theft-portal.com', riskLevel: 'High', riskScore: 0.94, source: 'model', category: 'Phishing', notes: '' }
                ];

                for (const data of demoUrls) {
                    await this.create(data);
                }
                console.log('✅ Initialized Firestore with 8 demo unsafe URLs');
            }
        } catch (error) {
            console.error('Error initializing demo data:', error);
        }
    }
}

module.exports = { UnsafeUrl };
