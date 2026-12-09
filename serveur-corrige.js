import { creerApp } from './corrige/app.js';

// Version corrigée (HOST=0.0.0.0 dans le conteneur).
const HOST = process.env.HOST ?? '127.0.0.1';
const PORT = Number(process.env.PORT ?? 3002);

creerApp().listen(PORT, HOST, () => console.log(`Version corrigée sur http://${HOST}:${PORT}`));
