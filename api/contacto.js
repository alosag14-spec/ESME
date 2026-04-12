import { createClient } from '@supabase/supabase-js';
import { Resend } from 'resend';

// ── Clientes (se inicializan una vez por instancia) ──────────────────────────
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

const resend = new Resend(process.env.RESEND_API_KEY);

// ── Servicios válidos (whitelist exacta) ─────────────────────────────────────
const SERVICIOS_VALIDOS = new Set([
  'levadiza',
  'abatible',
  'corrediza',
  'cortinas',
  'herreria',
  'estructuras',
  'mantenimiento',
  'otro',
]);

// ── Rate limiting simple en memoria ─────────────────────────────────────────
// Nota: en Vercel Serverless cada instancia tiene su propia memoria.
// Para un rate limiting robusto en producción, usar Upstash Redis.
// Esto funciona bien para volúmenes bajos de tráfico.
const intentos = new Map();
const LIMITE = 3;          // máximo de envíos
const VENTANA_MS = 600000; // en 10 minutos

function verificarRateLimit(ip) {
  const ahora = Date.now();
  const registro = intentos.get(ip);

  if (!registro || ahora - registro.inicio > VENTANA_MS) {
    intentos.set(ip, { inicio: ahora, count: 1 });
    return true;
  }

  if (registro.count >= LIMITE) return false;

  registro.count++;
  return true;
}

// ── Sanitizar texto: elimina HTML y caracteres de control ────────────────────
function sanitizar(valor) {
  if (typeof valor !== 'string') return '';
  return valor
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;')
    .replace(/\//g, '&#x2F;')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '') // caracteres de control
    .trim();
}

// ── Validaciones ─────────────────────────────────────────────────────────────
function validarEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 150;
}

function validarTelefono(tel) {
  return /^[\d\s\(\)\-\+]{7,20}$/.test(tel);
}

// ── Handler principal ────────────────────────────────────────────────────────
export default async function handler(req, res) {
  // Solo aceptar POST
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Método no permitido' });
  }

  // Verificar origen (CSRF básico)
  const origin = req.headers['origin'] || '';
  const allowed = process.env.ALLOWED_ORIGIN || '';
  if (origin !== allowed) {
    return res.status(403).json({ error: 'Origen no permitido' });
  }

  // Rate limiting por IP
  const ip = req.headers['x-forwarded-for']?.split(',')[0].trim() || 'unknown';
  if (!verificarRateLimit(ip)) {
    return res.status(429).json({ error: 'Demasiados intentos. Espera unos minutos e intenta de nuevo.' });
  }

  // Extraer y sanitizar campos
  const {
    nombre: nombreRaw,
    empresa: empresaRaw,
    telefono: telefonoRaw,
    email: emailRaw,
    servicio: servicioRaw,
    descripcion: descripcionRaw,
  } = req.body;

  const nombre      = sanitizar(nombreRaw     || '');
  const empresa     = sanitizar(empresaRaw    || '');
  const telefono    = sanitizar(telefonoRaw   || '');
  const email       = sanitizar(emailRaw      || '');
  const servicio    = sanitizar(servicioRaw   || '');
  const descripcion = sanitizar(descripcionRaw|| '');

  // Validaciones server-side
  const errores = [];

  if (!nombre || nombre.length < 2 || nombre.length > 100) {
    errores.push('El nombre debe tener entre 2 y 100 caracteres.');
  }
  if (empresa.length > 100) {
    errores.push('El nombre de empresa es demasiado largo.');
  }
  if (!telefono || !validarTelefono(telefono)) {
    errores.push('Teléfono inválido.');
  }
  if (!email || !validarEmail(email)) {
    errores.push('Correo electrónico inválido.');
  }
  if (!SERVICIOS_VALIDOS.has(servicio)) {
    errores.push('Selecciona un servicio válido.');
  }
  if (descripcion.length > 2000) {
    errores.push('La descripción es demasiado larga.');
  }

  if (errores.length > 0) {
    return res.status(400).json({ error: errores.join(' ') });
  }

  // Guardar en Supabase
  const { error: dbError } = await supabase
    .from('contactos')
    .insert([{
      nombre,
      empresa:     empresa || null,
      telefono,
      email,
      servicio,
      descripcion: descripcion || null,
      ip_origen:   ip,
    }]);

  if (dbError) {
    console.error('Error DB:', dbError.message);
    return res.status(500).json({ error: 'No se pudo guardar tu solicitud. Intenta más tarde.' });
  }

  // Enviar correo de notificación a ESME
  const { error: emailError } = await resend.emails.send({
    from:    'Formulario ESME <notificaciones@esme.mx>',
    to:      ['ventas@esme.mx'],
    subject: `Nueva solicitud de cotización — ${servicio}`,
    html: `
      <h2>Nueva solicitud de cotización</h2>
      <table cellpadding="8" style="border-collapse:collapse;">
        <tr><td><strong>Nombre:</strong></td><td>${nombre}</td></tr>
        <tr><td><strong>Empresa:</strong></td><td>${empresa || '—'}</td></tr>
        <tr><td><strong>Teléfono:</strong></td><td>${telefono}</td></tr>
        <tr><td><strong>Email:</strong></td><td>${email}</td></tr>
        <tr><td><strong>Servicio:</strong></td><td>${servicio}</td></tr>
        <tr><td><strong>Descripción:</strong></td><td>${descripcion || '—'}</td></tr>
      </table>
    `,
  });

  if (emailError) {
    // El registro ya se guardó — no es un error crítico, solo lo logueamos
    console.error('Error correo:', emailError.message);
  }

  return res.status(200).json({ ok: true, mensaje: 'Tu solicitud fue enviada. Te contactaremos pronto.' });
}
