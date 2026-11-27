export function slugify(input, options = {}) {
  const sep = options.sep || '-';
  const max = Number.isFinite(options.max) ? options.max : 80;
  return String(input || '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, sep)
    .replace(new RegExp(`^${sep}+|${sep}+$`, 'g'), '')
    .slice(0, max);
}
