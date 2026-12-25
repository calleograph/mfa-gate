// Оформление программы — то же, что у панели: стили, шрифты и значки копируются из server/web, второй копии в Git нет.
import { cpSync, rmSync } from 'node:fs';
rmSync('app/assets', { recursive: true, force: true });
for (const d of ['css', 'fonts', 'icons', 'img']) cpSync(`../server/web/assets/${d}`, `app/assets/${d}`, { recursive: true });
