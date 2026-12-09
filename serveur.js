import { creerApp } from './vulnerable/app.js';
// Écoute locale uniquement : ne jamais exposer cette application.
creerApp().listen(3001, '127.0.0.1', () => console.log('http://127.0.0.1:3001'));
