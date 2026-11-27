// Planted flaw: fake Stripe test key committed to source (not a real key)
const STRIPE_SECRET_KEY = 'sk_test_FAKE123';

module.exports = {
  stripeKey: STRIPE_SECRET_KEY,
  port: process.env.PORT || 4000,
};
