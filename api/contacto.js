const { createClient } = require('@supabase/supabase-js');
const { Resend } = require('resend');

// ── Clientes ─────────────────────────────────────────────────────────────────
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

// ── Rate limiting en memoria ──────────────────────────────────────────────────
// NOTA: Funciona por instancia serverless. Para rate limiting global en
// producción de alto volumen, reemplazar con Upstash Redis.
const intentos = new Map();
const LIMITE     = 3;
const VENTANA_MS = 600000; // 10 minutos

function verificarRateLimit(ip) {
  const ahora    = Date.now();
  const registro = intentos.get(ip);

  if (!registro || ahora - registro.inicio > VENTANA_MS) {
    intentos.set(ip, { inicio: ahora, count: 1 });
    return true;
  }
  if (registro.count >= LIMITE) return false;
  registro.count++;
  return true;
}

// ── Sanitizar texto: elimina HTML y caracteres de control ─────────────────────
function sanitizar(valor) {
  if (typeof valor !== 'string') return '';
  return valor
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;')
    .replace(/\//g, '&#x2F;')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '')
    .trim();
}

// ── Validaciones ──────────────────────────────────────────────────────────────
function validarEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 150;
}

function validarTelefono(tel) {
  // Al menos 7 dígitos reales, permite espacios, guiones y paréntesis
  const soloDigitos = tel.replace(/[\s\(\)\-\+]/g, '');
  return /^\d{7,15}$/.test(soloDigitos);
}

function validarOrigen(req) {
  const origin  = (req.headers['origin'] || '').trim();
  const allowed = (process.env.ALLOWED_ORIGIN || '').trim();

  // Si no hay ALLOWED_ORIGIN configurado, bloqueamos todo por seguridad
  if (!allowed) return false;

  // Origin debe coincidir exactamente
  return origin === allowed;
}

// ── Handler principal ─────────────────────────────────────────────────────────
module.exports = async function handler(req, res) {
  // Headers de seguridad en cada respuesta
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');

  try {
    // Solo aceptar POST
    if (req.method !== 'POST') {
      return res.status(405).json({ error: 'Método no permitido' });
    }

    // Verificar origen (CSRF básico)
    if (!validarOrigen(req)) {
      console.warn(`[SEGURIDAD] Origen bloqueado: ${req.headers['origin']} | IP: ${req.headers['x-forwarded-for']}`);
      return res.status(403).json({ error: 'Origen no permitido' });
    }

    // Rate limiting por IP
    const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown';
    if (!verificarRateLimit(ip)) {
      console.warn(`[SEGURIDAD] Rate limit alcanzado: ${ip}`);
      return res.status(429).json({ error: 'Demasiados intentos. Espera unos minutos e intenta de nuevo.' });
    }

    // Verificar que el body existe y es un objeto
    if (!req.body || typeof req.body !== 'object') {
      return res.status(400).json({ error: 'Solicitud inválida.' });
    }

    // Extraer y sanitizar campos
    const nombre      = sanitizar(req.body.nombre      || '');
    const empresa     = sanitizar(req.body.empresa     || '');
    const telefono    = sanitizar(req.body.telefono    || '');
    const email       = sanitizar(req.body.email       || '').toLowerCase();
    const servicio    = sanitizar(req.body.servicio    || '');
    const descripcion = sanitizar(req.body.descripcion || '');

    // Validaciones server-side
    const errores = [];

    if (!nombre || nombre.length < 2 || nombre.length > 100)
      errores.push('El nombre debe tener entre 2 y 100 caracteres.');
    if (empresa.length > 100)
      errores.push('El nombre de empresa es demasiado largo.');
    if (!telefono || !validarTelefono(telefono))
      errores.push('Teléfono inválido.');
    if (!email || !validarEmail(email))
      errores.push('Correo electrónico inválido.');
    if (!SERVICIOS_VALIDOS.has(servicio))
      errores.push('Selecciona un servicio válido.');
    if (descripcion.length > 2000)
      errores.push('La descripción es demasiado larga.');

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
      console.error('[DB] Error al guardar contacto:', dbError.message);
      return res.status(500).json({ error: 'No se pudo guardar tu solicitud. Intenta más tarde.' });
    }

    // Enviar correo de notificación (no crítico — el registro ya se guardó)
    try {
      await resend.emails.send({
        from:    'Formulario ESME <notificaciones@esme.mx>',
        to:      ['ventas@esme.mx'],
        subject: `Nueva solicitud — ${servicio}`,
        html: `
          <h2 style="font-family:sans-serif;">Nueva solicitud de cotización</h2>
          <table cellpadding="8" style="border-collapse:collapse;font-family:sans-serif;">
            <tr><td><strong>Nombre:</strong></td><td>${nombre}</td></tr>
            <tr><td><strong>Empresa:</strong></td><td>${empresa || '—'}</td></tr>
            <tr><td><strong>Teléfono:</strong></td><td>${telefono}</td></tr>
            <tr><td><strong>Email:</strong></td><td>${email}</td></tr>
            <tr><td><strong>Servicio:</strong></td><td>${servicio}</td></tr>
            <tr><td><strong>Descripción:</strong></td><td>${descripcion || '—'}</td></tr>
          </table>
        `,
      });
    } catch (emailError) {
      // El registro ya se guardó — solo logueamos el error de correo
      console.error('[CORREO] Error al enviar notificación:', emailError.message);
    }

    return res.status(200).json({ ok: true, mensaje: 'Tu solicitud fue enviada. Te contactaremos pronto.' });

  } catch (err) {
    // Error inesperado — no exponer detalles al cliente
    console.error('[ERROR] Error inesperado en /api/contacto:', err.message, err.stack);
    return res.status(500).json({ error: 'Ocurrió un error inesperado. Intenta más tarde.' });
  }
};
