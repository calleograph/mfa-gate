// Свои роли администраторов: права по разделам и, если нужно, только сотрудники выбранных групп.
import { get } from '../api.js';
import { h, cellMain, chip, notice, num } from '../ui.js';
import { AREA } from '../labels.js';
import { crudPage } from './crud.js';

const LEVEL = { read: 'просмотр', write: 'изменение' };
const level = (perms, area) => (perms.includes(`${area}:write`) ? 'write' : perms.includes(`${area}:read`) ? 'read' : '');
const areas = (perms) => [...new Set(perms.map((x) => x.split(':')[0]))];

export function rolesPage(ctx) {
  return crudPage(ctx, {
    area: 'admins', endpoint: '/roles', title: 'Роли администраторов',
    desc: 'Свои роли в дополнение к четырём готовым: главный администратор, администратор, оператор, аудитор. Назначить роль можно в карточке пользователя.',
    createLabel: 'Создать роль', createTitle: 'Новая роль', createdText: 'Роль создана', formSize: 'lg',
    name: (r) => r.name,
    extras: async (c) => ({ groups: c.can('groups:read') ? (await get('/groups')).items : [] }),
    empty: { iconName: 'key-round', title: 'Своих ролей пока нет', text: 'Создайте роль, если готовые не подходят: например, поддержка филиала, которая видит только своих сотрудников.' },
    columns: ({ groups }) => [
      { label: 'Роль', primary: true, render: (r) => cellMain(r.name, r.admins ? `назначена: ${num(r.admins)}` : 'никому не назначена') },
      { label: 'Права', render: (r) => h('div', { class: 'chips' }, areas(r.permissions).map((a) => chip(`${AREA[a] || a}: ${LEVEL[level(r.permissions, a)]}`))) },
      { label: 'Кого видит', render: (r) => (r.group_ids.length ? h('div', { class: 'chips' }, r.group_ids.map((id) => chip(groups.find((g) => g.id === id)?.name || 'удалённая группа'))) : 'всех сотрудников') },
    ],
    fields: ({ groups }, row, data) => [
      { name: 'name', label: 'Название', required: true, placeholder: 'Поддержка филиала' },
      { name: 'scope', type: 'choices', label: 'Каких сотрудников видит', default: 'all', options: [
        { value: 'all', label: 'Всех', icon: 'users', hint: 'И все общие настройки, на которые есть права.' },
        { value: 'groups', label: 'Только из групп', icon: 'users-round', hint: 'Их карточки, телефоны, входы и журнал. Остальных как будто нет.' }] },
      { name: 'group_ids', type: 'checks', label: 'Группы', options: groups.map((g) => ({ value: g.id, label: g.name, hint: g.directory_group ? 'с участниками из каталога' : '' })), emptyText: 'Групп пока нет: создайте их в разделе «Группы».' },
      { type: 'section', label: 'Права', hint: 'Изменение включает просмотр. Раздел без прав в меню не появится.' },
      ...areas(data.permissions).map((a) => ({ name: `p_${a}`, type: 'select', label: AREA[a] || a, half: true, options: [{ value: '', label: 'Нет доступа' },
        ...['read', 'write'].filter((m) => data.permissions.includes(`${a}:${m}`)).map((m) => ({ value: m, label: m === 'read' ? 'Просмотр' : 'Изменение' }))] })),
      { type: 'node', node: notice('info', 'Администраторов и роли меняет только главный администратор, в свою роль это право не добавить. «Каталоги: изменение» — сильное право: каталог решает, чей пароль верный.') },
    ],
    toForm: (r) => ({ ...r, scope: r.group_ids.length ? 'groups' : 'all', ...Object.fromEntries(areas(r.permissions).map((a) => [`p_${a}`, level(r.permissions, a)])) }),
    onFormReady(f, _row, { scoped_permissions: scoped, permissions }) {
      const sync = () => {
        const limited = f.controls.scope.getValue() === 'groups';
        f.show('group_ids', limited);
        for (const a of areas(permissions)) {
          f.show(`p_${a}`, !limited || scoped.includes(`${a}:read`));
          const write = f.controls[`p_${a}`].querySelector('[value="write"]');
          if (write) write.disabled = limited && !scoped.includes(`${a}:write`);
          if (write?.disabled && write.selected) f.controls[`p_${a}`].value = 'read';
        }
      };
      f.controls.scope.addEventListener('change', sync);
      sync();
    },
    toBody(v, row, f) {
      const limited = v.scope === 'groups';
      if (limited && !v.group_ids.length) { f.setErrors([{ field: 'group_ids', message: 'Выберите хотя бы одну группу' }]); return false; }
      const permissions = Object.entries(v).filter(([k, m]) => k.startsWith('p_') && m).map(([k, m]) => `${k.slice(2)}:${m}`);
      if (!permissions.length) { f.setErrors([{ field: 'p_users', message: 'Дайте хотя бы одно право' }]); return false; }
      return { name: v.name, permissions, group_ids: limited ? v.group_ids : [] };
    },
    deleteText: () => 'Роль, назначенную хотя бы одному администратору, удалить нельзя.',
  });
}
