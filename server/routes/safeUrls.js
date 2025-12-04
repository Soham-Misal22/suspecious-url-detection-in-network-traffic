const express = require('express');
const router = express.Router();
const { SafeUrl } = require('../models/SafeUrl');
const { verifyToken, requireAdmin } = require('../middleware/auth');

// GET /api/safe-urls - Get all safe URLs (with filters & pagination)
// Protected: Authenticated users can view
router.get('/safe-urls', verifyToken, async (req, res) => {
    try {
        const result = await SafeUrl.findAll(req.query, req.query);
        res.json(result);
    } catch (error) {
        res.status(500).json({ error: 'Failed to fetch safe URLs' });
    }
});

// POST /api/safe-urls - Create a new safe URL
// Protected: Admin only
router.post('/safe-urls', verifyToken, requireAdmin, async (req, res) => {
    try {
        const { url, domain, category, source, notes } = req.body;

        if (!url || !domain) {
            return res.status(400).json({ error: 'URL and Domain are required' });
        }

        const newUrl = await SafeUrl.create({
            url,
            domain,
            category,
            source,
            notes
        });

        res.status(201).json(newUrl);
    } catch (error) {
        res.status(500).json({ error: 'Failed to create safe URL' });
    }
});

// PUT /api/safe-urls/:id - Update a safe URL
// Protected: Admin only
router.put('/safe-urls/:id', verifyToken, requireAdmin, async (req, res) => {
    try {
        const updatedUrl = await SafeUrl.update(req.params.id, req.body);
        if (!updatedUrl) {
            return res.status(404).json({ error: 'Safe URL not found' });
        }
        res.json(updatedUrl);
    } catch (error) {
        res.status(500).json({ error: 'Failed to update safe URL' });
    }
});

// DELETE /api/safe-urls/:id - Delete a safe URL
// Protected: Admin only
router.delete('/safe-urls/:id', verifyToken, requireAdmin, async (req, res) => {
    try {
        const success = await SafeUrl.delete(req.params.id);
        if (!success) {
            return res.status(404).json({ error: 'Safe URL not found' });
        }
        res.json({ message: 'Safe URL deleted successfully' });
    } catch (error) {
        res.status(500).json({ error: 'Failed to delete safe URL' });
    }
});

// POST /api/ingest/safe-url - Ingest URL from external system (upsert)
// Public (or protected by API key in future) - for ML model/Extension
router.post('/ingest/safe-url', async (req, res) => {
    try {
        const { url, domain, category, source, detectedAt } = req.body;

        if (!url) {
            return res.status(400).json({ error: 'URL is required' });
        }

        const result = await SafeUrl.upsert({
            url,
            domain: domain || new URL(url).hostname,
            category: category || 'Unknown',
            source: source || 'external',
            firstDetected: detectedAt || new Date().toISOString()
        });

        res.status(200).json({ message: 'Safe URL processed successfully', id: result.id });
    } catch (error) {
        console.error('Ingest error:', error);
        res.status(500).json({ error: 'Failed to process safe URL' });
    }
});

module.exports = router;
