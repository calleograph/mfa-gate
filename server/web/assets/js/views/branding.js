// Вид кабинета и страниц входа: название, логотип, цвет и к кому обратиться.
import { get, put } from '../api.js';
import { h, pageHead, panel, button, notice, loadingRegion, formDialog, toast } from '../ui.js';

const THEME = { light: 'светлой', dark: 'тёмной' };
const fact = (k, v) => h('div', null, h('dt', { text: k }), h('dd', null, v));
const base64 = (file) => new Promise((resolve, reject) => {
  const r = new FileReader();
  r.onload = () => resolve(r.result.split(',')[1] || '');
  r.onerror = () => reject(r.error);
  r.readAsDataURL(file);
});

export async function brandingPage(ctx) {
  const { main, can, signal } = ctx;
  main.append(h('div', { class: 'panel' }, loadingRegion(4)));
  const d = await get('/branding', null, signal);

  const edit = () => {
    const file = h('input', { type: 'file', class: 'input', id: 'br-logo', accept: 'image/png,image/svg+xml,.png,.svg' });
    formDialog({
      title: 'Вид страниц входа', size: 'lg', values: { ...d, own_color: Boolean(d.color), color: d.color || '#2563eb' },
      fields: [
        { name: 'name', label: 'Название организации', placeholder: 'MFA Gate', hint: 'Рядом с логотипом в кабинете и на страницах входа. Пусто — «MFA Gate».' },
        { type: 'node', node: h('div', { class: 'field' }, h('label', { for: 'br-logo', text: 'Логотип' }), file,
          h('p', { class: 'hint', text: 'PNG или SVG до 200 КБ. Лежит на белой подложке, поэтому тёмный логотип виден и в тёмной теме, а белый — нет.' }), h('div', { class: 'field-error', id: 'br-logo-e', role: 'alert', hidden: true })) },
        d.logo ? { name: 'drop_logo', type: 'switch', label: 'Убрать логотип' } : null,
        { name: 'own_color', type: 'switch', label: 'Свой основной цвет', hint: 'Кнопки и ссылки в кабинете и в панели. Если цвет плохо виден на фоне, MFA Gate чуть сдвинет оттенок.' },
        { name: 'color', type: 'color', label: 'Цвет', half: true },
        { type: 'section', label: 'К кому обратиться', hint: 'Видно на страницах входа и на страницах ошибок, ещё до ввода пароля. Пустые поля не показываются.' },
        { name: 'contact', label: 'Текст', placeholder: 'Не получается войти? Служба поддержки, с 9 до 18' },
        { name: 'phone', label: 'Телефон', type: 'tel', half: true },
        { name: 'email', label: 'Почта', type: 'email', half: true, placeholder: 'help@example.org' },
        { name: 'url', label: 'Ссылка', type: 'url', placeholder: 'https://help.example.org' },
      ].filter(Boolean),
      onReady: (f) => {
        const sync = () => f.show('color', f.controls.own_color.checked);
        f.controls.own_color.addEventListener('change', sync);
        sync();
      },
      async onSubmit(v, f) {
        const bad = f.el.querySelector('#br-logo-e');
        bad.hidden = true;
        const body = { name: v.name, color: v.own_color ? v.color : '', contact: v.contact, phone: v.phone, email: v.email, url: v.url };
        if (file.files[0]) body.logo = file.files[0].size > 200_000 ? 'too big' : await base64(file.files[0]);
        else if (v.drop_logo) body.logo = '';
        const error = (message) => { bad.textContent = message; bad.hidden = false; file.focus(); return false; };
        if (body.logo === 'too big') return error('Файл больше 200 КБ');
        try { await put('/branding', body); } catch (err) {
          if (err.fields?.some((x) => x.field === 'logo')) return error(err.message);
          throw err;
        }
        toast('Вид страниц входа сохранён');
        document.querySelector('link[href^="/api/v1/portal/brand.css"]').href = `/api/v1/portal/brand.css?${Date.now()}`;
        ctx.reload();
      },
    });
  };

  main.replaceChildren(
    pageHead({ title: 'Вид страниц входа', desc: 'Сотрудники увидят название и логотип своей организации и будут знать, к кому обратиться. Ничего не задано — страницы выглядят как обычно.',
      actions: can('system:write') ? [button('Изменить', { kind: 'primary', iconName: 'pencil', onClick: edit })] : [] }),
    h('div', { class: 'grid stretch' },
      h('div', { class: 'c-6' }, panel({ title: 'Организация', body: h('div', { class: 'panel-body stack-s' },
        h('div', { class: 'logo-now' }, d.logo ? h('img', { class: 'brand-logo', src: d.logo, alt: 'Логотип организации' }) : h('span', { class: 'muted', text: 'Логотип не задан: показываем знак MFA Gate.' })),
        h('dl', { class: 'facts' }, fact('Название', d.name || 'MFA Gate'), fact('Цвет', d.color || 'обычный синий')),
        d.adjusted.length ? notice('info', `В ${d.adjusted.map((t) => THEME[t]).join(' и ')} теме цвет немного сдвинут: иначе кнопки сливались бы с фоном.`) : null) })),
      h('div', { class: 'c-6' }, panel({ title: 'К кому обратиться', body: h('div', { class: 'panel-body' },
        d.contact || d.phone || d.email || d.url ? h('dl', { class: 'facts' }, fact('Текст', d.contact || '—'), fact('Телефон', d.phone || '—'), fact('Почта', d.email || '—'), fact('Ссылка', d.url || '—'))
          : h('p', { class: 'muted', text: 'Не задано. Добавьте телефон или почту поддержки: их увидит сотрудник, который не смог войти.' })) }))));
}
