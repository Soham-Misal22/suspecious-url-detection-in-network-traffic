const db = require('../config/firebase');

const COLLECTION = 'safe_urls';

// SafeUrl Model (Firestore)
class SafeUrl {
    // Find all with filters and pagination
    static async findAll(filters = {}, pagination = {}) {
        const { search, source, category, page = 1, limit = 20 } = { ...filters, ...pagination };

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
            console.error('Error in SafeUrl.findAll:', error);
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
            console.error('Error in SafeUrl.findById:', error);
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
            console.error('Error in SafeUrl.findByUrl:', error);
            throw error;
        }
    }

    // Create new URL
    static async create(data) {
        const { url, domain, category, source = 'manual', notes } = data;

        const newUrl = {
            url,
            domain,
            category,
            source,
            firstDetected: data.firstDetected || new Date().toISOString(),
            lastSeen: new Date().toISOString(),
            notes
        };

        try {
            const docRef = await db.collection(COLLECTION).add(newUrl);
            return { id: docRef.id, ...newUrl };
        } catch (error) {
            console.error('Error in SafeUrl.create:', error);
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
            console.error('Error in SafeUrl.update:', error);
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
            console.error('Error in SafeUrl.upsert:', error);
            throw error;
        }
    }

    // Delete URL
    static async delete(id) {
        try {
            await db.collection(COLLECTION).doc(id).delete();
            return true;
        } catch (error) {
            console.error('Error in SafeUrl.delete:', error);
            return false;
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
                categoryDistribution: Object.entries(categoryDistribution).map(([category, count]) => ({ category, count })),
                last7Days
            };
        } catch (error) {
            console.error('Error in SafeUrl.getStats:', error);
            throw error;
        }
    }

    // Add some initial demo data
    static async initializeDemoData() {
        try {
            const snapshot = await db.collection(COLLECTION).limit(1).get();
            if (snapshot.empty) {
                console.log('Initializing demo data for Safe URLs in Firestore...');
                const demoUrls = [
                    { url: 'https://google.com', domain: 'google.com', source: 'manual', category: 'Search Engine', notes: 'Whitelisted' },
                    { url: 'https://github.com', domain: 'github.com', source: 'manual', category: 'Development', notes: 'Trusted source' },
                    { url: 'https://stackoverflow.com', domain: 'stackoverflow.com', source: 'model', category: 'Education', notes: 'Safe' },
                    { url: 'https://wikipedia.org', domain: 'wikipedia.org', source: 'model', category: 'Education', notes: 'Safe' },
                    { url: 'https://amazon.com', domain: 'amazon.com', source: 'manual', category: 'Shopping', notes: 'Safe' }
                ];

                for (const data of demoUrls) {
                    await this.create(data);
                }
                console.log('✅ Initialized Firestore with 5 demo Safe URLs');
            }
        } catch (error) {
            console.error('Error initializing Safe URL demo data:', error);
        }
    }
}

module.exports = { SafeUrl };
