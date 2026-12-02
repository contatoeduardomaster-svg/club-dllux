// =========================================================
// CLOUDFLARE PAGES FUNCTION: functions/api/state.js
// Blindagem total de senhas/PINs no servidor D1
// =========================================================

const DEFAULT_SECRETS = {
  adminPin: '1234',
  residents: {
    '32165498700': { pin: '1234', secretAnswer: 'rex' },
    '11122233344': { pin: '4321', secretAnswer: 'ana' }
  },
  stores: {
    'LOJA-VP01': '4821',
    'LOJA-VS02': '6194'
  },
  partners: {
    'PARC-01': '7392',
    'PARC-02': '5028'
  }
};

function cleanDigits(str) {
  return String(str || '').replace(/\D/g, '');
}

function sanitizeStateForPublic(rawState) {
  if (!rawState || typeof rawState !== 'object') return rawState;
  const pub = JSON.parse(JSON.stringify(rawState));

  if (pub.config) {
    delete pub.config.adminPin;
  }
  if (Array.isArray(pub.residents)) {
    pub.residents = pub.residents.map(r => {
      const copy = { ...r };
      delete copy.pin;
      delete copy.secretAnswer;
      return copy;
    });
  }
  if (Array.isArray(pub.stores)) {
    pub.stores = pub.stores.map(s => {
      const copy = { ...s };
      delete copy.password;
      return copy;
    });
  }
  if (Array.isArray(pub.partners)) {
    pub.partners = pub.partners.map(p => {
      const copy = { ...p };
      delete copy.password;
      return copy;
    });
  }
  return pub;
}

function mergeSecretsIntoState(incomingState, existingState) {
  const merged = JSON.parse(JSON.stringify(incomingState || {}));
  const old = existingState || {};

  // 1. Config Admin PIN
  if (!merged.config) merged.config = {};
  if (!merged.config.adminPin) {
    merged.config.adminPin = (old.config && old.config.adminPin) || DEFAULT_SECRETS.adminPin;
  }

  // 2. Moradores (PIN + Resposta Secreta)
  if (Array.isArray(merged.residents)) {
    merged.residents = merged.residents.map(r => {
      const cpfKey = cleanDigits(r.cpf);
      const oldRes = Array.isArray(old.residents)
        ? old.residents.find(o => o.id === r.id || cleanDigits(o.cpf) === cpfKey)
        : null;
      const def = DEFAULT_SECRETS.residents[cpfKey] || {};
      return {
        ...r,
        pin: r.pin || (oldRes && oldRes.pin) || def.pin || '1234',
        secretAnswer: r.secretAnswer || (oldRes && oldRes.secretAnswer) || def.secretAnswer || ''
      };
    });
  }

  // 3. Lojas (Senha Exclusiva)
  if (Array.isArray(merged.stores)) {
    merged.stores = merged.stores.map(s => {
      const codeKey = String(s.code || '').toUpperCase();
      const oldStore = Array.isArray(old.stores)
        ? old.stores.find(o => o.id === s.id || String(o.code || '').toUpperCase() === codeKey)
        : null;
      return {
        ...s,
        password: s.password || (oldStore && oldStore.password) || DEFAULT_SECRETS.stores[codeKey] || '1234'
      };
    });
  }

  // 4. Parceiros (Senha Exclusiva)
  if (Array.isArray(merged.partners)) {
    merged.partners = merged.partners.map(p => {
      const codeKey = String(p.code || '').toUpperCase();
      const oldPartner = Array.isArray(old.partners)
        ? old.partners.find(o => o.id === p.id || String(o.code || '').toUpperCase() === codeKey)
        : null;
      return {
        ...p,
        password: p.password || (oldPartner && oldPartner.password) || DEFAULT_SECRETS.partners[codeKey] || '1234'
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

    const sanitizedRows = (results || []).map(row => {
      let parsed = null;
      try {
        parsed = row.state_json ? JSON.parse(row.state_json) : null;
      } catch (e) {}
      return {
        ...row,
        state_json: parsed ? JSON.stringify(sanitizeStateForPublic(parsed)) : row.state_json
      };
    });

    return new Response(JSON.stringify({ ok: true, rows: sanitizedRows }), { headers });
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
    const { action, id, name, region, sigla, state } = body;
    const neighborhoodId = String(id || 'clube-vp-solange');

    // Busca estado atual no D1 (se existir)
    const row = await env.DB.prepare(
      'SELECT state_json FROM neighborhoods WHERE id = ?1'
    ).bind(neighborhoodId).first();

    let existingState = null;
    if (row && row.state_json) {
      try {
        existingState = JSON.parse(row.state_json);
      } catch (e) {}
    }

    // =========================================================
    // AÇÃO DE AUTENTICAÇÃO SEGURA NO SERVIDOR (SEM EXPOR SENHAS)
    // =========================================================
    if (action === 'login') {
      const { role, code, cpf, pin, password } = body;
      const st = existingState || {};

      if (role === 'admin') {
        const expectedPin = env.ADMIN_PIN || (st.config && st.config.adminPin) || DEFAULT_SECRETS.adminPin;
        if (String(pin || '').trim() !== String(expectedPin)) {
          return new Response(JSON.stringify({ ok: false, error: 'PIN administrativo incorreto.' }), { status: 401, headers });
        }
        return new Response(JSON.stringify({
          ok: true,
          adminData: {
            stores: (st.stores || []).map(s => ({
              id: s.id,
              password: s.password || DEFAULT_SECRETS.stores[String(s.code || '').toUpperCase()] || ''
            })),
            partners: (st.partners || []).map(p => ({
              id: p.id,
              password: p.password || DEFAULT_SECRETS.partners[String(p.code || '').toUpperCase()] || ''
            }))
          }
        }), { headers });
      }

      if (role === 'morador') {
        const cpfClean = cleanDigits(cpf);
        const res = (st.residents || []).find(r => cleanDigits(r.cpf) === cpfClean);
        if (!res) {
          return new Response(JSON.stringify({ ok: false, error: 'CPF não encontrado. Crie sua carteira gratuita!' }), { status: 404, headers });
        }
        const expectedPin = res.pin || (DEFAULT_SECRETS.residents[cpfClean] && DEFAULT_SECRETS.residents[cpfClean].pin) || '1234';
        if (String(pin || '').trim() !== String(expectedPin)) {
          return new Response(JSON.stringify({ ok: false, error: 'PIN incorreto!' }), { status: 401, headers });
        }
        return new Response(JSON.stringify({ ok: true, userId: res.id }), { headers });
      }

      if (role === 'loja') {
        const codeUpper = String(code || '').trim().toUpperCase();
        const store = (st.stores || []).find(s => String(s.code || '').toUpperCase() === codeUpper);
        if (!store) {
          return new Response(JSON.stringify({ ok: false, error: 'Código da loja ou senha inválidos.' }), { status: 401, headers });
        }
        const expectedPass = store.password || DEFAULT_SECRETS.stores[codeUpper] || '';
        if (String(password || '').trim() !== String(expectedPass)) {
          return new Response(JSON.stringify({ ok: false, error: 'Código da loja ou senha inválidos.' }), { status: 401, headers });
        }
        return new Response(JSON.stringify({ ok: true, userId: store.id }), { headers });
      }

      if (role === 'parceiro') {
        const codeUpper = String(code || '').trim().toUpperCase();
        const partner = (st.partners || []).find(p => String(p.code || '').toUpperCase() === codeUpper);
        if (!partner) {
          return new Response(JSON.stringify({ ok: false, error: 'Código ou senha do parceiro inválidos.' }), { status: 401, headers });
        }
        const expectedPass = partner.password || DEFAULT_SECRETS.partners[codeUpper] || '';
        if (String(password || '').trim() !== String(expectedPass)) {
          return new Response(JSON.stringify({ ok: false, error: 'Código ou senha do parceiro inválidos.' }), { status: 401, headers });
        }
        return new Response(JSON.stringify({ ok: true, userId: partner.id }), { headers });
      }

      return new Response(JSON.stringify({ ok: false, error: 'Perfil inválido.' }), { status: 400, headers });
    }

    // =========================================================
    // RECUPERAÇÃO DE PIN DO MORADOR NO SERVIDOR
    // =========================================================
    if (action === 'recover_pin') {
      const { cpf, last4, answer, newPin } = body;
      if (!existingState || !Array.isArray(existingState.residents)) {
        return new Response(JSON.stringify({ ok: false, error: 'Cadastro não encontrado.' }), { status: 404, headers });
      }
      const cpfClean = cleanDigits(cpf);
      const res = existingState.residents.find(r => cleanDigits(r.cpf) === cpfClean);
      if (!res) {
        return new Response(JSON.stringify({ ok: false, error: 'CPF não localizado.' }), { status: 404, headers });
      }
      if (!cleanDigits(res.phone).endsWith(cleanDigits(last4)) || cleanDigits(last4).length !== 4) {
        return new Response(JSON.stringify({ ok: false, error: 'Os 4 últimos dígitos do WhatsApp não conferem.' }), { status: 401, headers });
      }
      const expectedAns = (res.secretAnswer || (DEFAULT_SECRETS.residents[cpfClean] && DEFAULT_SECRETS.residents[cpfClean].secretAnswer) || '').toLowerCase();
      if (String(answer || '').trim().toLowerCase() !== expectedAns) {
        return new Response(JSON.stringify({ ok: false, error: 'Resposta secreta incorreta.' }), { status: 401, headers });
      }
      if (!/^\d{4}$/.test(String(newPin || '').trim())) {
        return new Response(JSON.stringify({ ok: false, error: 'O novo PIN precisa ter 4 números.' }), { status: 400, headers });
      }

      res.pin = String(newPin).trim();
      await env.DB.prepare(
        `UPDATE neighborhoods SET state_json = ?1, updated_at = datetime('now') WHERE id = ?2`
      ).bind(JSON.stringify(existingState), neighborhoodId).run();

      return new Response(JSON.stringify({ ok: true, userId: res.id }), { headers });
    }

    // =========================================================
    // SALVAR ESTADO NO BANCO D1 (PRESERVANDO SENHAS NO SERVIDOR)
    // =========================================================
    if (!id || !state) {
      return new Response(JSON.stringify({ ok: false, error: 'Dados inválidos' }), { status: 400, headers });
    }

    const stateToPersist = mergeSecretsIntoState(state, existingState);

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
