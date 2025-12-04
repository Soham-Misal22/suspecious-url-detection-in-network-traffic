const express = require('express');
const { UnsafeUrl } = require('../models/UnsafeUrl');
const { verifyToken, requireAdmin } = require('../middleware/auth');

const router = express.Router();

// GET /api/unsafe-urls/feed - Get all unsafe URLs as text/plain (for extensions)
router.get('/unsafe-urls/feed', async (req, res) => {
    try {
        const urls = await UnsafeUrl.getAllUrlStrings();
        res.header('Content-Type', 'text/plain');
        res.send(urls.join('\n'));
    } catch (error) {
        console.error('Error fetching unsafe URL feed:', error);
        res.status(500).send('Internal server error');
    }
});

// GET /api/unsafe-urls - Get all unsafe URLs with filters
router.get('/unsafe-urls', verifyToken, async (req, res) => {
    try {
        const { search, risk, source, category, page, limit } = req.query;

        const result = await UnsafeUrl.findAll(
            { search, risk, source, category },
            { page, limit }
        );

        res.json(result);
    } catch (error) {
        console.error('Error fetching unsafe URLs:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});

// GET /api/unsafe-urls/:id - Get single unsafe URL
router.get('/unsafe-urls/:id', verifyToken, async (req, res) => {
    try {
        const url = await UnsafeUrl.findById(req.params.id);

        if (!url) {
            return res.status(404).json({ error: 'URL not found' });
        }

        res.json(url);
    } catch (error) {
        console.error('Error fetching unsafe URL:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});

// POST /api/unsafe-urls - Create new unsafe URL (Admin only)
router.post('/unsafe-urls', verifyToken, requireAdmin, async (req, res) => {
    try {
        const { url, domain, riskScore, riskLevel, category, source, notes } = req.body;

        if (!url || !riskLevel || !category) {
            return res.status(400).json({ error: 'URL, riskLevel, and category are required' });
        }

        // Auto-derive domain if not provided
        let finalDomain = domain;
        if (!finalDomain) {
            try {
                const urlObj = new URL(url);
                finalDomain = urlObj.hostname;
            } catch (e) {
                return res.status(400).json({ error: 'Invalid URL format' });
            }
        }

        const newUrl = await UnsafeUrl.create({
            url,
            domain: finalDomain,
            riskScore,
            riskLevel,
            category,
            source: source || 'manual',
            notes
        });

        res.status(201).json(newUrl);
    } catch (error) {
        if (error.message && error.message.includes('UNIQUE constraint failed')) {
            return res.status(409).json({ error: 'URL already exists' });
        }
        console.error('Error creating unsafe URL:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});

// PUT /api/unsafe-urls/:id - Update unsafe URL (Admin only)
router.put('/unsafe-urls/:id', verifyToken, requireAdmin, async (req, res) => {
    try {
        const { url, domain, riskScore, riskLevel, category, source, notes } = req.body;

        const updated = await UnsafeUrl.update(req.params.id, {
            url,
            domain,
            riskScore,
            riskLevel,
            category,
            source,
            notes
        });

        if (!updated) {
            return res.status(404).json({ error: 'URL not found' });
        }

        res.json(updated);
    } catch (error) {
        console.error('Error updating unsafe URL:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});

// DELETE /api/unsafe-urls/:id - Delete unsafe URL (Admin only)
router.delete('/unsafe-urls/:id', verifyToken, requireAdmin, async (req, res) => {
    try {
        const deleted = await UnsafeUrl.delete(req.params.id);

        if (!deleted) {
            return res.status(404).json({ error: 'URL not found' });
        }

        res.json({ message: 'URL deleted successfully' });
    } catch (error) {
        console.error('Error deleting unsafe URL:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});

// POST /api/ingest/unsafe-url - Ingest URL from external system (upsert)
router.post('/ingest/unsafe-url', async (req, res) => {
    try {
        const { url, domain, riskScore, riskLevel, category, source, detectedAt } = req.body;

        if (!url || !riskLevel || !category) {
            return res.status(400).json({ error: 'URL, riskLevel, and category are required' });
        }

        // Auto-derive domain if not provided
        let finalDomain = domain;
        if (!finalDomain) {
            try {
                const urlObj = new URL(url);
                finalDomain = urlObj.hostname;
            } catch (e) {
                return res.status(400).json({ error: 'Invalid URL format' });
            }
        }

        const result = await UnsafeUrl.upsert({
            url,
            domain: finalDomain,
            riskScore,
            riskLevel,
            category,
            source: source || 'model',
            notes: `Ingested from external system at ${detectedAt || new Date().toISOString()}`
        });

        res.status(200).json(result);
    } catch (error) {
        console.error('Error ingesting unsafe URL:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});

// GET /api/stats - Get statistics
router.get('/stats', verifyToken, async (req, res) => {
    try {
        const stats = await UnsafeUrl.getStats();
        res.json(stats);
    } catch (error) {
        console.error('Error fetching stats:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});

module.exports = router;
