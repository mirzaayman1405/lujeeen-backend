require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const rateLimit = require('express-rate-limit');
const { createClient } = require('@supabase/supabase-js');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

const app = express();
const PORT = process.env.PORT || 3000;

// Supabase client
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY
);

// Middleware
app.use(helmet());
app.use(cors({ origin: process.env.CORS_ORIGIN || '*' }));
app.use(express.json());
app.use(morgan('combined'));

const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 100 });
app.use('/api/', limiter);

// JWT Secret
const JWT_SECRET = process.env.JWT_SECRET || 'lujeeen-secret';

// Auth Middleware
const authMiddleware = async (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const { data: user } = await supabase.from('users').select('*').eq('id', decoded.userId).single();
    if (!user) return res.status(401).json({ error: 'Invalid user' });
    req.user = user;
    next();
  } catch (e) {
    res.status(401).json({ error: 'Invalid token' });
  }
};

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'healthy', service: 'Lujeeen CMS API' });
});

// API Info
app.get('/api', (req, res) => {
  res.json({ name: 'Lujeeen CMS API', version: '1.0.0' });
});

// AUTH ROUTES
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  const { data: user } = await supabase.from('users').select('*').eq('email', email).single();
  if (!user || !await bcrypt.compare(password, user.password_hash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: '24h' });
  res.json({ success: true, data: { token, user: { id: user.id, email: user.email, full_name: user.full_name, role: user.role } } });
});

app.get('/api/auth/profile', authMiddleware, (req, res) => {
  res.json({ success: true, data: req.user });
});

// CONTAINERS ROUTES
app.get('/api/containers', authMiddleware, async (req, res) => {
  const { data, error } = await supabase.from('containers').select('*').order('created_at', { ascending: false });
  res.json({ success: true, data: data || [] });
});

app.get('/api/containers/stats', authMiddleware, async (req, res) => {
  const { data } = await supabase.from('containers').select('status');
  const stats = { total: data?.length || 0, available: 0, in_use: 0, maintenance: 0 };
  data?.forEach(c => { if (stats[c.status] !== undefined) stats[c.status]++; });
  res.json({ success: true, data: stats });
});

app.get('/api/containers/:id', authMiddleware, async (req, res) => {
  const { data } = await supabase.from('containers').select('*').eq('id', req.params.id).single();
  res.json({ success: true, data });
});

app.post('/api/containers', authMiddleware, async (req, res) => {
  const code = `CNT-${Date.now().toString(36).toUpperCase()}`;
  const { data } = await supabase.from('containers').insert({ ...req.body, container_code: code }).select().single();
  res.json({ success: true, data });
});

app.put('/api/containers/:id', authMiddleware, async (req, res) => {
  const { data } = await supabase.from('containers').update(req.body).eq('id', req.params.id).select().single();
  res.json({ success: true, data });
});

app.delete('/api/containers/:id', authMiddleware, async (req, res) => {
  await supabase.from('containers').delete().eq('id', req.params.id);
  res.json({ success: true, message: 'Deleted' });
});

// DRIVERS ROUTES
app.get('/api/drivers', authMiddleware, async (req, res) => {
  const { data } = await supabase.from('drivers').select('*').order('created_at', { ascending: false });
  res.json({ success: true, data: data || [] });
});

app.get('/api/drivers/:id', authMiddleware, async (req, res) => {
  const { data } = await supabase.from('drivers').select('*').eq('id', req.params.id).single();
  res.json({ success: true, data });
});

app.post('/api/drivers', authMiddleware, async (req, res) => {
  const code = `DRV-${Date.now().toString(36).toUpperCase()}`;
  const { data } = await supabase.from('drivers').insert({ ...req.body, driver_code: code }).select().single();
  res.json({ success: true, data });
});

app.put('/api/drivers/:id', authMiddleware, async (req, res) => {
  const { data } = await supabase.from('drivers').update(req.body).eq('id', req.params.id).select().single();
  res.json({ success: true, data });
});

app.delete('/api/drivers/:id', authMiddleware, async (req, res) => {
  await supabase.from('drivers').delete().eq('id', req.params.id);
  res.json({ success: true, message: 'Deleted' });
});

// VEHICLES ROUTES
app.get('/api/vehicles', authMiddleware, async (req, res) => {
  const { data } = await supabase.from('vehicles').select('*').order('created_at', { ascending: false });
  res.json({ success: true, data: data || [] });
});

app.get('/api/vehicles/:id', authMiddleware, async (req, res) => {
  const { data } = await supabase.from('vehicles').select('*').eq('id', req.params.id).single();
  res.json({ success: true, data });
});

app.post('/api/vehicles', authMiddleware, async (req, res) => {
  const code = `VEH-${Date.now().toString(36).toUpperCase()}`;
  const { data } = await supabase.from('vehicles').insert({ ...req.body, vehicle_code: code }).select().single();
  res.json({ success: true, data });
});

app.put('/api/vehicles/:id', authMiddleware, async (req, res) => {
  const { data } = await supabase.from('vehicles').update(req.body).eq('id', req.params.id).select().single();
  res.json({ success: true, data });
});

app.delete('/api/vehicles/:id', authMiddleware, async (req, res) => {
  await supabase.from('vehicles').delete().eq('id', req.params.id);
  res.json({ success: true, message: 'Deleted' });
});

// CUSTOMERS ROUTES
app.get('/api/customers', authMiddleware, async (req, res) => {
  const { data } = await supabase.from('customers').select('*').order('created_at', { ascending: false });
  res.json({ success: true, data: data || [] });
});

app.get('/api/customers/:id', authMiddleware, async (req, res) => {
  const { data } = await supabase.from('customers').select('*').eq('id', req.params.id).single();
  res.json({ success: true, data });
});

app.post('/api/customers', authMiddleware, async (req, res) => {
  const code = `CUS-${Date.now().toString(36).toUpperCase()}`;
  const { data } = await supabase.from('customers').insert({ ...req.body, customer_code: code }).select().single();
  res.json({ success: true, data });
});

app.put('/api/customers/:id', authMiddleware, async (req, res) => {
  const { data } = await supabase.from('customers').update(req.body).eq('id', req.params.id).select().single();
  res.json({ success: true, data });
});

app.delete('/api/customers/:id', authMiddleware, async (req, res) => {
  await supabase.from('customers').delete().eq('id', req.params.id);
  res.json({ success: true, message: 'Deleted' });
});

// SCANNER/QR ROUTES
app.get('/api/scanner/lookup', async (req, res) => {
  const { code } = req.query;
  if (!code) return res.status(400).json({ error: 'Code required' });
  
  let result = null;
  const { data: container } = await supabase.from('containers').select('*').eq('container_code', code).single();
  if (container) result = { type: 'container', item: container };
  
  if (!result) {
    const { data: driver } = await supabase.from('drivers').select('*').eq('driver_code', code).single();
    if (driver) result = { type: 'driver', item: driver };
  }
  
  if (!result) {
    const { data: vehicle } = await supabase.from('vehicles').select('*').eq('vehicle_code', code).single();
    if (vehicle) result = { type: 'vehicle', item: vehicle };
  }
  
  if (!result) return res.status(404).json({ error: 'Not found' });
  res.json({ success: true, data: result });
});

// DASHBOARD ROUTES
app.get('/api/dashboard/overview', authMiddleware, async (req, res) => {
  const [containers, drivers, vehicles, customers] = await Promise.all([
    supabase.from('containers').select('status'),
    supabase.from('drivers').select('status'),
    supabase.from('vehicles').select('status'),
    supabase.from('customers').select('status')
  ]);
  
  res.json({
    success: true,
    data: {
      containers: { total: containers.data?.length || 0 },
      drivers: { total: drivers.data?.length || 0 },
      vehicles: { total: vehicles.data?.length || 0 },
      customers: { total: customers.data?.length || 0 }
    }
  });
});

// Start server
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Lujeeen CMS API running on port ${PORT}`);
});
