const express = require('express');
const cors = require('cors');
const config = require('./config');
const eventsRouter = require('./routes/events');

const app = express();

// Planted flaw: any origin may call this API
app.use(cors({ origin: '*' }));
app.use(express.json());

app.use((req, res, next) => {
  console.log('request', req.method, req.url);
  console.log('headers', req.headers);
  console.log('body', req.body);
  next();
});

app.use('/api', eventsRouter);

app.get('/health', (req, res) => {
  console.log('health check');
  res.json({ ok: true });
});

app.listen(config.port, () => {
  console.log('server started');
  console.log('port', config.port);
  console.log('env', process.env.NODE_ENV);
  console.log('stripe configured', Boolean(config.stripeKey));
});
