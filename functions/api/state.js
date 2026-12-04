// =========================================================
// CLOUDFLARE PAGES FUNCTION: functions/api/state.js
// Sincronização, blindagem de senhas e suporte a Pergunta Secreta
// =========================================================

const DEFAULT_SECRETS = {
  adminPin: '1234',
  residents: {
    '32165498700': { pin: '1234', secretQuestion: 'Nome do primeiro animal de estimação', secretAnswer: 'rex' },
    '11122233344': { pin: '1234', secretQuestion: 'Nome da sua mãe', secretAnswer: 'ana' }
  },
  stores: {
    'LOJA-VP01': '1234',
    'LOJA-VS02': '1234'
  },
  partners: {
    'PARC-01': '1234',
    'PARC-02': '1234'
  }
};

function cleanDigits(value) {
  return String(value || '').replace(/\D/g, '');
}

function mergeSecretsIntoState(incomingState, existingState, passwordOverrides) {
  const merged = JSON.parse(JSON.stringify(incomingState || {}));
  const old = existingState || {};
  const overrides = passwordOverrides && typeof passwordOverrides === 'object' ? passwordOverrides : {};

  if (!merged.config) merged.config = {};
  if (overrides.adminPin) {
    merged.config.adminPin = String(overrides.adminPin);
  } else if (!merged.config.adminPin) {
    merged.config.adminPin = (old.config && old.config.adminPin) || DEFAULT_SECRETS.adminPin;
  }

  if (Array.isArray(merged.residents)) {
    merged.residents = merged.residents.map(r => {
      const cpfKey = cleanDigits(r.cpf);
      const oldRes = Array.isArray(old.residents)
        ? old.residents.find(o => o.id === r.id || cleanDigits(o.cpf) === cpfKey)
        : null;
      const def = DEFAULT_SECRETS.residents[cpfKey] || {};
      const explicitPass = r.password || r.pin;
      const overridePass = overrides.residents && overrides.residents[r.id];
      const resolvedPass = overridePass || explicitPass || (oldRes && (oldRes.password || oldRes.pin)) || def.pin || '1234';
      return {
        ...r,
        password: String(resolvedPass),
        pin: String(resolvedPass),
        secretQuestion: r.secretQuestion || (oldRes && oldRes.secretQuestion) || def.secretQuestion || 'Nome do primeiro animal de estimação',
        secretAnswer: r.secretAnswer || (oldRes && oldRes.secretAnswer) || def.secretAnswer || ''
      };
    });
  }

  if (Array.isArray(merged.stores)) {
    merged.stores = merged.stores.map(s => {
      const codeKey = String(s.code || '').toUpperCase();
      const oldStore = Array.isArray(old.stores)
        ? old.stores.find(o => o.id === s.id || String(o.code || '').toUpperCase() === codeKey)
        : null;
      const defPass = DEFAULT_SECRETS.stores[codeKey] || '1234';
      const explicitPass = s.password || s.pin;
      const overridePass = overrides.stores && overrides.stores[s.id];
      const resolvedPass = overridePass || explicitPass || (oldStore && (oldStore.password || oldStore.pin)) || defPass;
      return {
        ...s,
        password: String(resolvedPass),
        pin: String(resolvedPass)
      };
    });
  }

  if (Array.isArray(merged.partners)) {
    merged.partners = merged.partners.map(p => {
      const codeKey = String(p.code || '').toUpperCase();
      const oldPartner = Array.isArray(old.partners)
        ? old.partners.find(o => o.id === p.id || String(o.code || '').toUpperCase() === codeKey)
        : null;
      const defPass = DEFAULT_SECRETS.partners[codeKey] || '1234';
      const explicitPass = p.password || p.pin;
      const overridePass = overrides.partners && overrides.partners[p.id];
      const resolvedPass = overridePass || explicitPass || (oldPartner && (oldPartner.password || oldPartner.pin)) || defPass;
      return {
        ...p,
        password: String(resolvedPass),
        pin: String(resolvedPass)
      };
    });
  }

  return merged;
}

export async function onRequestGet({ env }) {
  const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
  try {
    if (!env.DB) {
      return new Response(JSON.stringify({ ok: false, error: 'Binding DB (D1) não configurado.' }), { status: 500, headers });
    }

    const { results } = await env.DB.prepare(
      'SELECT id, name, region, sigla, state_json FROM neighborhoods ORDER BY rowid ASC'
    ).all();

    return new Response(JSON.stringify({ ok: true, rows: results || [] }), { headers });
  } catch (err) {
    return new Response(JSON.stringify({ ok: false, error: err.message }), { status: 500, headers });
  }
}

export async function onRequestPost({ request, env }) {
  const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
  try {
    if (!env.DB) {
      return new Response(JSON.stringify({ ok: false, error: 'Binding DB (D1) não configurado.' }), { status: 500, headers });
    }

    const body = await request.json();
    const { action, id, name, region, sigla, state, passwordOverrides } = body;
    const isResetRequest = action === 'reset' || !!body.reset;
    const neighborhoodId = String(id || 'clube-vp-solange');

    const row = await env.DB.prepare(
      'SELECT state_json FROM neighborhoods WHERE id = ?1'
    ).bind(neighborhoodId).first();

    let existingState = null;
    if (row && row.state_json) {
      try {
        existingState = JSON.parse(row.state_json);
      } catch (e) {}
    }

    if (!id || !state) {
      return new Response(JSON.stringify({ ok: false, error: 'Dados inválidos' }), { status: 400, headers });
    }

    const stateToPersist = isResetRequest
      ? JSON.parse(JSON.stringify(state))
      : mergeSecretsIntoState(state, existingState, passwordOverrides);

    await env.DB.prepare(
      `INSERT INTO neighborhoods (id, name, region, sigla, state_json, updated_at)
       VALUES (?1, ?2, ?3, ?4, ?5, datetime('now'))
       ON CONFLICT(id) DO UPDATE SET
         name = excluded.name,
         region = excluded.region,
         sigla = excluded.sigla,
         state_json = excluded.state_json,
         updated_at = datetime('now')`
    )
      .bind(
        neighborhoodId,
        String(name || 'Clube Vila Princesa Isabel e Vila Solange'),
        String(region || 'Rede Dllux • Guaianases'),
        String(sigla || 'VP'),
        JSON.stringify(stateToPersist)
      )
      .run();

    return new Response(JSON.stringify({ ok: true }), { headers });
  } catch (err) {
    return new Response(JSON.stringify({ ok: false, error: err.message }), { status: 500, headers });
  }
}
