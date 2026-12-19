'use strict';
const { createApp } = require('./src/app');

const port = Number(process.env.PORT || 3000);
const { app } = createApp();
app.listen(port, () => {
  console.log(`Chainly Ecosystem running at http://localhost:${port}`);
  console.log('Demo admin: admin@chainly.id / chainly-admin');
});
