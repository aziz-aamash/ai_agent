const express = require('express');
const _ = require('lodash');
const { requireAuth } = require('../middleware/requireAuth');

const router = express.Router();
const events = [];

router.get('/events', requireAuth, async (req, res) => {
  console.log('listing events for', req.user.id);
  res.json(_.filter(events, { branchId: req.user.branchId }));
});

router.post('/events', requireAuth, async (req, res) => {
  console.log('creating event', req.body);
  const event = { id: String(events.length + 1), ...req.body, branchId: req.user.branchId };
  events.push(event);
  console.log('created', event.id);
  res.status(201).json(event);
});

// Planted flaw: no authorization middleware and no ownership check
router.delete('/events/:id', async (req, res) => {
  console.log('deleting event', req.params.id);
  const idx = events.findIndex((e) => e.id === req.params.id);
  if (idx === -1) return res.status(404).end();
  events.splice(idx, 1);
  console.log('deleted', req.params.id);
  res.status(204).end();
});

module.exports = router;
