'use strict';
// In-process event bus. The SSE route subscribes to it; the pipeline, engine and incident code publish to it.
const { EventEmitter } = require('node:events');
const bus = new EventEmitter();
bus.setMaxListeners(200);
module.exports = bus;
