// =========================================================
// CLOUDFLARE PAGES FUNCTION: functions/api/state.js
// Sanitização pública + Autenticação no servidor + Blindagem Pix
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

function maskCpf(cpf) {
  const d = cleanDigits(cpf);
  if (d.length !== 11) return '***.***.***-**';
  return `${d.slice(0, 3)}.***.***-${d.slice(9)}`;
}

// Remove senhas, PINs, respostas secretas, chaves Pix e comprovantes da resposta pública
function sanitizePublicState(rawState) {
  const src = JSON.parse(JSON.stringify(rawState || {}));
  return {
    config: {
      adminFeePercent: src.config?.adminFeePercent ?? 25,
      pointValueBrl: src.config?.pointValueBrl ?? 1.5
    },
    rewardPoolBrl: Number(src.rewardPoolBrl || 0),
    adminRevenueBrl: Number(src.adminRevenueBrl || 0),
    stores: Array.isArray(src.stores)
      ? src.stores.map(s => ({
          id: s.id,
          code: s.code,
          name: s.name,
          sector: s.sector,
          photo: s.photo || '',
          cashbackPercent: Number(s.cashbackPercent || 10),
          prepaidBalanceBrl: Number(s.prepaidBalanceBrl || 0),
          active: s.active !== false
        }))
      : [],
    partners: Array.isArray(src.partners)
      ? src.partners.map(p => ({
          id: p.id,
          code: p.code,
          name: p.name,
          sector: p.sector,
          receivableBrl: Number(p.receivableBrl || 0),
          active: p.active !== false
        }))
      : [],
    residents: Array.isArray(src.residents)
      ? src.residents.map(r => ({
          id: r.id,
          name: r.name,
          cpfMasked: maskCpf(r.cpf),
          secretQuestion: r.secretQuestion || 'Nome do primeiro animal de estimação',
          points: Number(r.points || 0),
          active: r.active !== false
        }))
      : [],
    rewards: Array.isArray(src.rewards) ? src.rewards : [],
    vouchers: Array.isArray(src.vouchers) ? src.vouchers : [],
    purchaseRequests: Array.isArray(src.purchaseRequests) ? src.purchaseRequests : [],
    rechargeRequests: Array.isArray(src.rechargeRequests)
      ? src.rechargeRequests.map(req => ({
          id: req.id,
          storeId: req.storeId,
          storeName: req.storeName,
          storeCode: req.storeCode,
          amountBrl: Number(req.amountBrl || 0),
          note: req.note || '',
          status: req.status || 'pending',
          date: req.date || '',
          hasReceipt: Boolean(req.receiptData || req.hasReceipt)
        }))
      : [],
    pushMessages: Array.isArray(src.pushMessages) ? src.pushMessages : []
  };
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
  if (!merged.config.clubPixKey && old.config && old.config.clubPixKey) {
    merged.config.clubPixKey = old.config.clubPixKey;
  }
  if (!merged.config.clubPixName && old.config && old.config.clubPixName) {
    merged.config.clubPixName = old.config.clubPixName;
  }

  if (Array.isArray(merged.residents)) {
    merged.residents = merged.residents.map(r => {
      const cpfKey = cleanDigits(r.cpf);
      const oldRes = Array.isArray(old.residents)
        ? old.residents.find(o => o.id === r.id || (cpfKey && cleanDigits(o.cpf) === cpfKey))
        : null;
      const def = DEFAULT_SECRETS.residents[cpfKey] || {};
      const explicitPass = r.password || r.pin;
      const overridePass = overrides.residents && overrides.residents[r.id];
      const resolvedPass = overridePass || explicitPass || (oldRes && (oldRes.password || oldRes.pin)) || def.pin || '1234';
      const resolvedCpf = (r.cpf && !String(r.cpf).includes('*'))
        ? r.cpf
        : ((oldRes && oldRes.cpf && !String(oldRes.cpf).includes('*')) ? oldRes.cpf : (r.cpf || ''));
      return {
        ...r,
        cpf: resolvedCpf,
        phone: r.phone || (oldRes && oldRes.phone) || '',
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
        cnpj: s.cnpj || (oldStore && oldStore.cnpj) || '',
        whatsapp: s.whatsapp || (oldStore && oldStore.whatsapp) || '',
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
        cnpj: p.cnpj || (oldPartner && oldPartner.cnpj) || '',
        whatsapp: p.whatsapp || (oldPartner && oldPartner.whatsapp) || '',
        pixKey: p.pixKey || (oldPartner && oldPartner.pixKey) || '',
        password: String(resolvedPass),
        pin: String(resolvedPass)
      };
    });
  }

  // Preserva imagens de comprovantes já gravadas no D1 quando o cliente envia lista sanitizada
  if (Array.isArray(merged.rechargeRequests)) {
    merged.rechargeRequests = merged.rechargeRequests.map(req => {
      const oldReq = Array.isArray(old.rechargeRequests)
        ? old.rechargeRequests.find(o => o.id === req.id)
        : null;
      return {
        ...req,
        receiptData: req.receiptData || (oldReq && oldReq.receiptData) || ''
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

    const safeRows = (results || []).map(row => {
      let safeJson = row.state_json;
      if (row.state_json) {
        try {
          safeJson = JSON.stringify(sanitizePublicState(JSON.parse(row.state_json)));
        } catch (e) {}
      }
      return {
        id: row.id,
        name: row.name,
        region: row.region,
        sigla: row.sigla,
        state_json: safeJson
      };
    });

    return new Response(JSON.stringify({ ok: true, rows: safeRows }), { headers });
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

    // 1. AUTENTICAÇÃO SEGURA NO SERVIDOR (Nenhuma senha ou Pix exposto publicamente)
    if (action === 'auth') {
      const role = String(body.role || '');
      const fullState = existingState || {};

      if (role === 'admin') {
        const expectedPin = String(fullState.config?.adminPin || DEFAULT_SECRETS.adminPin);
        if (String(body.pin || '').trim() !== expectedPin) {
          return new Response(JSON.stringify({ ok: false, error: 'PIN Master ADM incorreto.' }), { status: 401, headers });
        }
        return new Response(JSON.stringify({ ok: true, fullState }), { headers });
      }

      if (role === 'loja') {
        const code = String(body.code || '').trim().toUpperCase();
        const pass = String(body.password || '').trim();
        const store = (fullState.stores || []).find(
          s => String(s.code || '').toUpperCase() === code && String(s.password || s.pin || DEFAULT_SECRETS.stores[code] || '1234') === pass
        );
        if (!store) {
          return new Response(JSON.stringify({ ok: false, error: 'Código ou senha da loja inválidos.' }), { status: 401, headers });
        }
        return new Response(JSON.stringify({
          ok: true,
          store,
          clubPix: {
            clubPixKey: fullState.config?.clubPixKey || '',
            clubPixName: fullState.config?.clubPixName || 'Clube Vila Princesa Isabel & Vila Solange'
          }
        }), { headers });
      }

      if (role === 'parceiro') {
        const code = String(body.code || '').trim().toUpperCase();
        const pass = String(body.password || '').trim();
        const partner = (fullState.partners || []).find(
          p => String(p.code || '').toUpperCase() === code && String(p.password || p.pin || DEFAULT_SECRETS.partners[code] || '1234') === pass
        );
        if (!partner) {
          return new Response(JSON.stringify({ ok: false, error: 'Código ou senha do parceiro inválidos.' }), { status: 401, headers });
        }
        return new Response(JSON.stringify({ ok: true, partner }), { headers });
      }

      if (role === 'morador') {
        const cpfDigits = cleanDigits(body.cpf);
        const pass = String(body.password || '').trim();
        const resident = (fullState.residents || []).find(r => {
          const rCpf = cleanDigits(r.cpf);
          const def = DEFAULT_SECRETS.residents[rCpf] || {};
          const rPass = String(r.password || r.pin || def.pin || '1234').trim();
          return rCpf === cpfDigits && rPass === pass;
        });
        if (!resident) {
          return new Response(JSON.stringify({ ok: false, error: 'CPF ou senha incorretos.' }), { status: 401, headers });
        }
        if (resident.active === false) {
          return new Response(JSON.stringify({ ok: false, error: 'Cadastro bloqueado. Procure a administração.' }), { status: 403, headers });
        }
        return new Response(JSON.stringify({ ok: true, resident }), { headers });
      }

      if (role === 'morador-recover') {
        const cpfDigits = cleanDigits(body.cpf);
        const last4 = cleanDigits(body.last4);
        const answer = String(body.secretAnswer || '').trim().toLowerCase();
        const newPass = String(body.newPassword || '').trim();
        const resident = (fullState.residents || []).find(r => cleanDigits(r.cpf) === cpfDigits);
        if (!resident) {
          return new Response(JSON.stringify({ ok: false, error: 'CPF não encontrado.' }), { status: 404, headers });
        }
        if (cleanDigits(resident.phone).slice(-4) !== last4) {
          return new Response(JSON.stringify({ ok: false, error: 'Os 4 últimos dígitos do WhatsApp não conferem.' }), { status: 401, headers });
        }
        const def = DEFAULT_SECRETS.residents[cpfDigits] || {};
        const expectedAns = String(resident.secretAnswer || def.secretAnswer || '').trim().toLowerCase();
        if (expectedAns !== answer) {
          return new Response(JSON.stringify({ ok: false, error: 'Resposta da pergunta secreta incorreta.' }), { status: 401, headers });
        }
        resident.password = newPass;
        resident.pin = newPass;
        await env.DB.prepare(
          `UPDATE neighborhoods SET state_json = ?1, updated_at = datetime('now') WHERE id = ?2`
        ).bind(JSON.stringify(fullState), neighborhoodId).run();
        return new Response(JSON.stringify({ ok: true, resident }), { headers });
      }

      return new Response(JSON.stringify({ ok: false, error: 'Perfil de autenticação inválido.' }), { status: 400, headers });
    }

    // 2. PERSISTÊNCIA SEGURA DO ESTADO
    const isResetRequest = action === 'reset' || !!body.reset;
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
