// KeyTrust · Painel administrativo. Página estática: entra com a conta KeyTrust (owner/admin da equipe),
// lê pelo PostgREST (policies) e grava pela Edge Function painel-admin (que criptografa e registra).
/* global jsQR */
;(() => {
  const { url: URL_BASE, anonKey: ANON } = window.KEYTRUST
  const CHAVE_SESSAO = 'kt-painel-sessao'
  const app = document.getElementById('app')

  // ---------------------------------------------------------------------------
  // utilidades
  // ---------------------------------------------------------------------------
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
  const fmtData = (iso) => (iso ? new Date(iso).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' }) : '—')
  const fmtDia = (iso) => (iso ? new Date(iso).toLocaleDateString('pt-BR') : '—')
  const diaInput = (iso) => (iso ? new Date(iso).toLocaleDateString('en-CA', { timeZone: 'America/Sao_Paulo' }) : '')
  const norm = (t) => String(t ?? '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase()
  const $ = (sel, raiz = document) => raiz.querySelector(sel)
  const $$ = (sel, raiz = document) => [...raiz.querySelectorAll(sel)]

  function toast(msg, erro = false) {
    const el = document.createElement('div')
    el.className = 'toast' + (erro ? ' erro' : '')
    el.textContent = msg
    $('#toasts').appendChild(el)
    setTimeout(() => el.remove(), erro ? 7000 : 3500)
  }

  // ---------------------------------------------------------------------------
  // sessão / acesso ao Supabase
  // ---------------------------------------------------------------------------
  let sessao = null
  try { sessao = JSON.parse(localStorage.getItem(CHAVE_SESSAO) || 'null') } catch { sessao = null }
  const guardar = (s) => { sessao = s; if (s) localStorage.setItem(CHAVE_SESSAO, JSON.stringify(s)); else localStorage.removeItem(CHAVE_SESSAO) }

  async function auth(grant, body) {
    const r = await fetch(`${URL_BASE}/auth/v1/token?grant_type=${grant}`, { method: 'POST', headers: { 'Content-Type': 'application/json', apikey: ANON }, body: JSON.stringify(body) })
    const d = await r.json().catch(() => ({}))
    if (!r.ok) throw new Error(d.error_description || d.msg || 'E-mail ou senha inválidos')
    return { access_token: d.access_token, refresh_token: d.refresh_token, expires_at: Date.now() + (d.expires_in ?? 3600) * 1000, user: { id: d.user.id, email: d.user.email } }
  }
  let renovando = null
  async function sessaoValida(force = false) {
    if (!sessao) return null
    if (!force && sessao.expires_at - Date.now() > 60_000) return sessao
    renovando ??= auth('refresh_token', { refresh_token: sessao.refresh_token }).then((s) => { guardar(s); return s }, () => { guardar(null); return null }).finally(() => { renovando = null })
    return renovando
  }
  async function autenticado(fn) {
    let s = await sessaoValida()
    if (!s) throw Object.assign(new Error('Sessão expirada'), { status: 401 })
    let r = await fn(s)
    if (r.status === 401) {
      s = await sessaoValida(true)
      if (!s) throw Object.assign(new Error('Sessão expirada'), { status: 401 })
      r = await fn(s)
    }
    return r
  }
  async function rest(caminho, init = {}) {
    const r = await autenticado((s) => fetch(`${URL_BASE}/rest/v1/${caminho}`, { ...init, headers: { apikey: ANON, Authorization: `Bearer ${s.access_token}`, 'Content-Type': 'application/json', ...(init.headers || {}) } }))
    const texto = await r.text()
    if (!r.ok) throw new Error(`Falha ao consultar (${r.status}): ${texto.slice(0, 200)}`)
    return texto ? JSON.parse(texto) : null
  }
  const rpc = (nome, params) => rest(`rpc/${nome}`, { method: 'POST', body: JSON.stringify(params) })
  async function admin(body) {
    const r = await autenticado((s) => fetch(`${URL_BASE}/functions/v1/painel-admin`, { method: 'POST', headers: { apikey: ANON, Authorization: `Bearer ${s.access_token}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ team_id: E.equipe?.id, ...body }) }))
    const d = await r.json().catch(() => ({}))
    if (!r.ok) throw new Error(d.erro || `Falha (${r.status})`)
    return d
  }

  // ---------------------------------------------------------------------------
  // estado
  // ---------------------------------------------------------------------------
  const E = { equipe: null, papel: null, pessoas: [], portais: [], credenciais: [], totps: [], certs: [] }
  const pessoa = (id) => E.pessoas.find((p) => p.user_id === id)
  const emailDe = (id) => pessoa(id)?.email ?? (id ? id.slice(0, 8) + '…' : '—')
  const portalDe = (id) => E.portais.find((p) => p.id === id)
  const nomePortal = (id) => portalDe(id)?.name ?? id

  async function carregarEquipe() {
    const membros = await rest(`team_members?select=team_id,role,nivel,teams(id,name,slug)&user_id=eq.${sessao.user.id}`)
    const adm = membros.find((m) => m.role === 'owner' || m.role === 'admin')
    if (!adm) throw new Error('Sua conta não administra nenhuma equipe. Peça ao dono da equipe para liberar.')
    E.equipe = adm.teams
    E.papel = adm.role
  }
  async function carregar(oque = ['pessoas', 'portais', 'credenciais', 'totps', 'certs']) {
    const tarefas = {
      pessoas: () => rpc('kt_team_users', { p_team: E.equipe.id }),
      portais: () => rest('portals?select=*&order=name.asc'),
      credenciais: () => rest(`credentials?select=id,portal_id,holder_name,login,oab,perfil,notes,totp_secret_id,certificate_id,created_at,updated_at,revoked_at,credential_access(user_id,expires_at)&team_id=eq.${E.equipe.id}&order=holder_name.asc,portal_id.asc`),
      totps: () => rest(`totp_secrets?select=id,name,account_name,digits,period,algorithm,created_at,revoked_at,totp_access(user_id,expires_at)&team_id=eq.${E.equipe.id}&order=name.asc,account_name.asc`),
      certs: () => rest(`certificates?select=id,name,subject_cn,documento,issuer_cn,not_before,not_after,created_at,revoked_at,certificate_access(user_id,expires_at)&team_id=eq.${E.equipe.id}&order=name.asc`),
    }
    const res = await Promise.all(oque.map((k) => tarefas[k]()))
    oque.forEach((k, i) => { E[k] = res[i] })
  }

  // ---------------------------------------------------------------------------
  // modal genérico
  // ---------------------------------------------------------------------------
  // campos: [{ nome, rotulo, tipo, valor, opcoes:[{v,t}], obrigatorio, placeholder, ajuda, html }]
  function modal({ titulo, campos = [], html = '', botao = 'Salvar', perigo = false, aoSalvar, aoAbrir, largura }) {
    const dlg = document.createElement('dialog')
    if (largura) dlg.style.width = largura
    const campoHtml = (c) => {
      if (c.html) return c.html
      const base = `name="${esc(c.nome)}" ${c.obrigatorio ? 'required' : ''} ${c.placeholder ? `placeholder="${esc(c.placeholder)}"` : ''} ${c.attrs || ''}`
      let input
      if (c.tipo === 'select') input = `<select ${base}>${c.opcoes.map((o) => `<option value="${esc(o.v)}" ${String(o.v) === String(c.valor ?? '') ? 'selected' : ''}>${esc(o.t)}</option>`).join('')}</select>`
      else if (c.tipo === 'textarea') input = `<textarea ${base} rows="${c.linhas || 3}">${esc(c.valor)}</textarea>`
      else if (c.tipo === 'checkbox') input = `<label style="display:flex;gap:8px;align-items:center;font-weight:normal;color:var(--texto)"><input type="checkbox" ${base} ${c.valor ? 'checked' : ''}> ${esc(c.texto || '')}</label>`
      else input = `<input type="${c.tipo || 'text'}" ${base} value="${esc(c.valor)}" ${c.tipo === 'password' ? 'autocomplete="new-password"' : ''}>`
      return `<div class="campo" ${c.id ? `id="${c.id}"` : ''}>${c.tipo === 'checkbox' ? '' : `<label>${esc(c.rotulo)}</label>`}${input}${c.ajuda ? `<div class="ajuda">${c.ajuda}</div>` : ''}</div>`
    }
    dlg.innerHTML = `<form method="dialog"><div class="cab">${esc(titulo)}</div><div class="corpo"><div class="erro-form"></div>${html}${campos.map(campoHtml).join('')}</div>
      <div class="pe"><button type="button" class="cancelar">${aoSalvar ? 'Cancelar' : 'Fechar'}</button>${aoSalvar ? `<button type="submit" class="${perigo ? 'perigo' : 'primario'}">${esc(botao)}</button>` : ''}</div></form>`
    document.body.appendChild(dlg)
    const form = $('form', dlg)
    const erro = $('.erro-form', dlg)
    const fechar = () => { dlg.close(); dlg.remove() }
    $('.cancelar', dlg).onclick = fechar
    dlg.addEventListener('cancel', (e) => { e.preventDefault(); fechar() })
    form.onsubmit = async (e) => {
      e.preventDefault()
      if (!aoSalvar) return fechar()
      const dados = Object.fromEntries(new FormData(form).entries())
      $$('input[type=checkbox]', form).forEach((cb) => { dados[cb.name] = cb.checked })
      const btn = $('button[type=submit]', dlg)
      btn.disabled = true
      erro.style.display = 'none'
      try {
        const r = await aoSalvar(dados, dlg)
        if (r !== false) fechar()
      } catch (err) {
        erro.textContent = err.message || String(err)
        erro.style.display = 'block'
      } finally { btn.disabled = false }
    }
    dlg.showModal()
    aoAbrir?.(dlg)
    return dlg
  }
  const confirmar = (titulo, texto, botao = 'Confirmar') => new Promise((res) => {
    modal({ titulo, html: `<p>${texto}</p>`, botao, perigo: true, aoSalvar: async () => { res(true) } }).addEventListener('close', () => res(false))
  })

  // editor de "quem pode usar" (credencial, 2FA, certificado)
  function editarAcesso(tipo, registro, rotulo, acessos) {
    const atual = new Map(acessos.map((a) => [a.user_id, a.expires_at]))
    const linhas = E.pessoas.map((p) => `<label><input type="checkbox" name="u_${p.user_id}" ${atual.has(p.user_id) ? 'checked' : ''}>
      <span>${esc(p.email)} <span class="mini">${p.role === 'member' ? (p.nivel === 'consulta' ? 'consulta' : '') : p.role}</span></span>
      <input type="date" name="d_${p.user_id}" value="${diaInput(atual.get(p.user_id))}" title="Válido até (opcional)"></label>`).join('')
    modal({
      titulo: `Quem pode usar · ${rotulo}`,
      html: `<p class="mini" style="margin-top:0">Marque as pessoas. A data é opcional: depois dela o acesso expira sozinho.</p><div class="lista-acesso">${linhas || '<div class="vazio">Nenhuma pessoa na equipe</div>'}</div>`,
      aoSalvar: async (d) => {
        const usuarios = E.pessoas.filter((p) => d[`u_${p.user_id}`]).map((p) => ({ user_id: p.user_id, expires_at: d[`d_${p.user_id}`] || null }))
        await admin({ acao: 'acesso.definir', tipo, id: registro.id, usuarios })
        toast('Acessos atualizados')
        await recarregarTela()
      },
    })
  }
  const tagsAcesso = (acessos) => {
    if (!acessos?.length) return '<span class="tag aviso">ninguém</span>'
    return acessos.map((a) => {
      const venceu = a.expires_at && new Date(a.expires_at) < new Date()
      const nome = emailDe(a.user_id).split('@')[0]
      return `<span class="tag ${venceu ? 'erro' : ''}" title="${esc(emailDe(a.user_id))}${a.expires_at ? ' · até ' + fmtDia(a.expires_at) : ''}">${esc(nome)}${venceu ? ' (expirou)' : ''}</span>`
    }).join('')
  }
  const tagStatus = (r) => (r.revoked_at ? '<span class="tag erro">desativado</span>' : '<span class="tag ok">ativo</span>')
  const botoesStatus = (tipo, r) => `<button class="peq" data-acao="status" data-tipo="${tipo}" data-id="${r.id}" data-ativo="${r.revoked_at ? 1 : 0}">${r.revoked_at ? 'Reativar' : 'Desativar'}</button>`

  // ---------------------------------------------------------------------------
  // telas
  // ---------------------------------------------------------------------------
  const TELAS = {
    resumo: { titulo: 'Visão geral', sub: 'O que está no cofre da equipe e o que aconteceu por último.' },
    pessoas: { titulo: 'Pessoas', sub: 'Quem entra no KeyTrust, com qual papel e nível.' },
    credenciais: { titulo: 'Credenciais', sub: 'Logins e senhas dos tribunais. A senha fica criptografada e só é entregue à extensão na hora do login.' },
    totp: { titulo: 'Códigos 2FA', sub: 'Contas de dois fatores (TOTP). A seed nunca sai do servidor: a extensão recebe só o código.' },
    certificados: { titulo: 'Certificados A1', sub: 'Certificados digitais que assinam o login do PJe no lugar do PJeOffice.' },
    portais: { titulo: 'Portais', sub: 'Catálogo de sistemas dos tribunais que a extensão sabe abrir.' },
    registro: { titulo: 'Registro de uso', sub: 'Quem usou o quê, e as alterações feitas neste painel.' },
  }
  let telaAtual = 'resumo'
  let filtro = ''

  async function recarregarTela() {
    const mapa = { pessoas: ['pessoas'], credenciais: ['credenciais', 'totps', 'certs', 'pessoas', 'portais'], totp: ['totps', 'pessoas', 'credenciais'], certificados: ['certs', 'pessoas'], portais: ['portais', 'credenciais'], resumo: ['pessoas', 'credenciais', 'totps', 'certs'], registro: ['pessoas', 'portais'] }
    await carregar(mapa[telaAtual])
    desenharTela()
  }

  function layout() {
    app.className = 'app'
    app.innerHTML = `<aside class="menu"><div class="marca">Key<b>Trust</b></div><div class="equipe">${esc(E.equipe.name)}</div>
      <nav>${Object.entries(TELAS).map(([k, t]) => `<a href="#${k}" data-tela="${k}">${esc(t.titulo)}</a>`).join('')}</nav>
      <div class="rodape">${esc(sessao.user.email)}<br><a href="#" id="sair">Sair</a></div></aside>
      <main class="conteudo"><h1 id="titulo"></h1><p class="sub" id="subtitulo"></p><div id="tela"></div></main>`
    $('#sair').onclick = (e) => { e.preventDefault(); guardar(null); E.equipe = null; location.hash = ''; iniciar() }
  }

  async function irPara(tela) {
    telaAtual = TELAS[tela] ? tela : 'resumo'
    filtro = ''
    $$('.menu nav a').forEach((a) => a.classList.toggle('ativo', a.dataset.tela === telaAtual))
    $('#titulo').textContent = TELAS[telaAtual].titulo
    $('#subtitulo').textContent = TELAS[telaAtual].sub
    $('#tela').innerHTML = '<div class="carregando">Carregando…</div>'
    try { await recarregarTela() } catch (e) { $('#tela').innerHTML = `<div class="vazio">${esc(e.message)}</div>` }
  }

  function desenharTela() {
    const el = $('#tela')
    el.innerHTML = ({ resumo, pessoas: telaPessoas, credenciais: telaCredenciais, totp: telaTotp, certificados: telaCerts, portais: telaPortais, registro: telaRegistro })[telaAtual]()
    el.onclick = (e) => {
      const b = e.target.closest('button[data-acao]')
      if (b) acao(b.dataset, b)
    }
    const f = $('#filtro', el)
    if (f) {
      f.value = filtro
      f.oninput = () => { filtro = f.value; $('#lista', el).innerHTML = ({ pessoas: listaPessoas, credenciais: listaCredenciais, totp: listaTotp, certificados: listaCerts, portais: listaPortais })[telaAtual]() }
      f.focus()
    }
    if (telaAtual === 'registro') carregarRegistro()
    if (telaAtual === 'resumo') ultimasAcoes()
  }
  const barra = (botao, placeholder) => `<div class="barra"><input id="filtro" class="filtro" placeholder="${esc(placeholder)}"><span class="espaco"></span>${botao}</div>`
  const bate = (...campos) => !filtro || campos.some((c) => norm(c).includes(norm(filtro)))

  // ---- visão geral ----
  function resumo() {
    const ativos = (l) => l.filter((r) => !r.revoked_at).length
    const vencendo = E.certs.filter((c) => !c.revoked_at && new Date(c.not_after) < new Date(Date.now() + 30 * 864e5))
    const semAcesso = E.credenciais.filter((c) => !c.revoked_at && !c.credential_access?.length).length
    return `<div class="cards">
      <div class="card"><div class="n">${E.pessoas.length}</div><div class="l"><a href="#pessoas">pessoas na equipe</a></div></div>
      <div class="card"><div class="n">${ativos(E.credenciais)}</div><div class="l"><a href="#credenciais">credenciais ativas</a></div></div>
      <div class="card"><div class="n">${ativos(E.totps)}</div><div class="l"><a href="#totp">contas 2FA</a></div></div>
      <div class="card"><div class="n">${ativos(E.certs)}</div><div class="l"><a href="#certificados">certificados A1</a></div></div>
    </div>
    ${vencendo.length ? `<p><span class="tag aviso">atenção</span> Certificado vencendo em menos de 30 dias: ${vencendo.map((c) => `${esc(c.name)} (${fmtDia(c.not_after)})`).join(', ')}</p>` : ''}
    ${semAcesso ? `<p><span class="tag aviso">atenção</span> ${semAcesso} credencial(is) sem ninguém liberado: <a href="#credenciais">ver credenciais</a></p>` : ''}
    <h3>Últimas ações no painel</h3><div id="ultimas" class="carregando">Carregando…</div>`
  }

  // ---- pessoas ----
  const telaPessoas = () => barra('<button class="primario" data-acao="pessoa-nova">+ Nova pessoa</button>', 'Filtrar por e-mail') + '<div id="lista">' + listaPessoas() + '</div>'
  function listaPessoas() {
    const linhas = E.pessoas.filter((p) => bate(p.email)).map((p) => `<tr>
      <td>${esc(p.email)}${p.user_id === sessao.user.id ? ' <span class="mini">(você)</span>' : ''}</td>
      <td>${p.role === 'owner' ? '<span class="tag teal">dono</span>' : p.role === 'admin' ? '<span class="tag azul">administrador</span>' : '<span class="tag">membro</span>'}</td>
      <td>${p.nivel === 'consulta' ? '<span class="tag aviso">somente consulta</span>' : '<span class="tag ok">completo</span>'}</td>
      <td class="mini">${fmtData(p.last_sign_in_at)}</td>
      <td class="acoes"><button class="peq" data-acao="pessoa-editar" data-id="${p.user_id}">Editar</button><button class="peq" data-acao="pessoa-senha" data-id="${p.user_id}">Senha</button><button class="peq perigo" data-acao="pessoa-remover" data-id="${p.user_id}">Remover</button></td></tr>`)
    return `<table class="tabela"><thead><tr><th>E-mail</th><th>Papel</th><th>Nível</th><th>Último acesso</th><th></th></tr></thead><tbody>${linhas.join('') || '<tr><td colspan="5" class="vazio">Ninguém encontrado</td></tr>'}</tbody></table>`
  }
  const camposPessoa = (p = {}) => [
    { nome: 'role', rotulo: 'Papel', tipo: 'select', valor: p.role || 'member', opcoes: [{ v: 'member', t: 'Membro: usa a extensão' }, { v: 'admin', t: 'Administrador: usa a extensão e este painel' }, ...(E.papel === 'owner' ? [{ v: 'owner', t: 'Dono da equipe' }] : [])] },
    { nome: 'nivel', rotulo: 'Nível na extensão', tipo: 'select', valor: p.nivel || 'completo', opcoes: [{ v: 'completo', t: 'Completo: peticiona, assina, tudo' }, { v: 'consulta', t: 'Somente consulta: lê, mas não peticiona nem assina' }], ajuda: 'Quem administra não pode ser "somente consulta".' },
  ]
  function pessoaNova() {
    modal({ titulo: 'Nova pessoa', campos: [
      { nome: 'email', rotulo: 'E-mail', tipo: 'email', obrigatorio: true, placeholder: 'pessoa@escritorio.com.br' },
      { nome: 'senha', rotulo: 'Senha inicial', tipo: 'password', obrigatorio: true, attrs: 'minlength="8"', ajuda: 'Pelo menos 8 caracteres. Passe para a pessoa; ela usa no ícone da extensão.' },
      ...camposPessoa(),
    ], aoSalvar: async (d) => {
      const r = await admin({ acao: 'pessoa.criar', ...d })
      toast(r.conta_criada ? `Conta criada para ${d.email}` : `${d.email} entrou na equipe`)
      await recarregarTela()
    } })
  }
  function pessoaEditar(p) {
    modal({ titulo: `Editar · ${p.email}`, campos: camposPessoa(p), aoSalvar: async (d) => {
      await admin({ acao: 'pessoa.atualizar', user_id: p.user_id, ...d })
      toast('Pessoa atualizada'); await recarregarTela()
    } })
  }
  function pessoaSenha(p) {
    modal({ titulo: `Nova senha · ${p.email}`, campos: [{ nome: 'senha', rotulo: 'Nova senha', tipo: 'password', obrigatorio: true, attrs: 'minlength="8"', ajuda: 'A pessoa sai da extensão e entra de novo com esta senha.' }], aoSalvar: async (d) => {
      await admin({ acao: 'pessoa.senha', user_id: p.user_id, senha: d.senha })
      toast('Senha redefinida')
    } })
  }
  async function pessoaRemover(p) {
    if (!(await confirmar('Remover pessoa', `Tirar <b>${esc(p.email)}</b> da equipe? Ela perde todos os acessos (credenciais, 2FA, certificados) e a conta é apagada se não estiver em outra equipe.`, 'Remover'))) return
    const r = await admin({ acao: 'pessoa.remover', user_id: p.user_id })
    toast(r.conta_apagada ? 'Pessoa removida e conta apagada' : 'Pessoa removida da equipe'); await recarregarTela()
  }

  // ---- credenciais ----
  const telaCredenciais = () => barra('<button class="primario" data-acao="cred-nova">+ Nova credencial</button>', 'Filtrar por tribunal, titular ou login') + '<div id="lista">' + listaCredenciais() + '</div>'
  function listaCredenciais() {
    const linhas = E.credenciais.filter((c) => bate(nomePortal(c.portal_id), c.holder_name, c.login, c.portal_id)).map((c) => {
      const t = E.totps.find((x) => x.id === c.totp_secret_id)
      const cert = E.certs.find((x) => x.id === c.certificate_id)
      return `<tr class="${c.revoked_at ? 'inativo' : ''}">
      <td>${esc(nomePortal(c.portal_id))}<div class="mini">${esc(c.portal_id)}</div></td>
      <td>${esc(c.holder_name)}${c.oab ? `<div class="mini">OAB ${esc(c.oab)}</div>` : ''}</td>
      <td class="mono">${esc(c.login)}</td>
      <td>${t ? `<span class="tag teal" title="${esc([t.name, t.account_name].filter(Boolean).join(' — '))}">2FA</span>` : ''}${cert ? `<span class="tag azul" title="${esc(cert.name)}">A1</span>` : ''}${tagStatus(c)}</td>
      <td>${tagsAcesso(c.credential_access)}</td>
      <td class="mini">${fmtDia(c.updated_at)}</td>
      <td class="acoes"><button class="peq" data-acao="cred-editar" data-id="${c.id}">Editar</button><button class="peq" data-acao="acesso" data-tipo="credencial" data-id="${c.id}">Acessos</button>${botoesStatus('credencial', c)}<button class="peq perigo" data-acao="excluir" data-tipo="credencial" data-id="${c.id}">Excluir</button></td></tr>`
    })
    return `<table class="tabela"><thead><tr><th>Portal</th><th>Titular</th><th>Login</th><th>Status</th><th>Quem usa</th><th>Atualizada</th><th></th></tr></thead><tbody>${linhas.join('') || '<tr><td colspan="7" class="vazio">Nenhuma credencial</td></tr>'}</tbody></table>`
  }
  const campoTexto = (x) => `<div class="campo"><label>${esc(x.rotulo)}</label><input name="${x.nome}" value="${esc(x.valor)}" ${x.obrigatorio ? 'required' : ''} placeholder="${esc(x.placeholder || '')}"></div>`
  function credForm(c = {}) {
    const nova = !c.id
    modal({ titulo: nova ? 'Nova credencial' : `Editar · ${nomePortal(c.portal_id)} · ${c.login}`, campos: [
      { nome: 'portal_id', rotulo: 'Portal (tribunal / sistema)', tipo: 'select', valor: c.portal_id, opcoes: E.portais.filter((p) => p.active || p.id === c.portal_id).map((p) => ({ v: p.id, t: p.name })), ajuda: 'Não achou? Cadastre em <a href="#portais">Portais</a>.' },
      { html: `<div class="linha2">${[
        { nome: 'holder_name', rotulo: 'Titular', valor: c.holder_name, obrigatorio: true, placeholder: 'Débora' },
        { nome: 'login', rotulo: 'Login (CPF ou usuário)', valor: c.login, obrigatorio: true },
      ].map(campoTexto).join('')}</div>` },
      { nome: 'senha', rotulo: nova ? 'Senha do tribunal' : 'Nova senha do tribunal (deixe em branco para manter)', tipo: 'password', obrigatorio: nova },
      { html: `<div class="linha2">${[
        { nome: 'oab', rotulo: 'OAB (opcional)', valor: c.oab, placeholder: 'MG123456' },
        { nome: 'perfil', rotulo: 'Perfil (opcional)', valor: c.perfil, placeholder: 'Advogado' },
      ].map(campoTexto).join('')}</div>` },
      { nome: 'totp_secret_id', rotulo: 'Conta 2FA vinculada', tipo: 'select', valor: c.totp_secret_id || '', opcoes: [{ v: '', t: 'Sem 2FA' }, ...E.totps.filter((t) => !t.revoked_at).map((t) => ({ v: t.id, t: [t.name, t.account_name].filter(Boolean).join(' — ') }))] },
      { nome: 'certificate_id', rotulo: 'Certificado A1 vinculado (PJe)', tipo: 'select', valor: c.certificate_id || '', opcoes: [{ v: '', t: 'Nenhum (a extensão escolhe pelo nome do titular)' }, ...E.certs.filter((t) => !t.revoked_at).map((t) => ({ v: t.id, t: t.name }))] },
      { nome: 'notes', rotulo: 'Observações (opcional)', tipo: 'textarea', valor: c.notes, linhas: 2 },
    ], aoSalvar: async (d) => {
      const r = await admin({ acao: 'credencial.salvar', id: c.id, ...d })
      toast(nova ? 'Credencial criada' : 'Credencial atualizada')
      await recarregarTela()
      if (nova) editarAcesso('credencial', { id: r.id }, `${nomePortal(d.portal_id)} · ${d.login}`, [])
    } })
  }

  // ---- 2FA ----
  const telaTotp = () => barra('<button class="primario" data-acao="totp-nova">+ Nova conta 2FA</button>', 'Filtrar por nome ou conta') + '<div id="lista">' + listaTotp() + '</div>'
  function listaTotp() {
    const linhas = E.totps.filter((t) => bate(t.name, t.account_name)).map((t) => {
      const usada = E.credenciais.filter((c) => c.totp_secret_id === t.id)
      return `<tr class="${t.revoked_at ? 'inativo' : ''}">
      <td>${esc(t.name)}</td><td>${esc(t.account_name || '—')}</td>
      <td class="mini">${t.digits} díg. / ${t.period}s${t.algorithm !== 'SHA1' ? ' / ' + t.algorithm : ''}</td>
      <td>${usada.map((c) => `<span class="tag" title="${esc(c.login)}">${esc(nomePortal(c.portal_id))}</span>`).join('') || '<span class="mini">nenhuma credencial</span>'}</td>
      <td>${tagStatus(t)}</td><td>${tagsAcesso(t.totp_access)}</td>
      <td class="acoes"><button class="peq" data-acao="totp-codigo" data-id="${t.id}">Ver código</button><button class="peq" data-acao="totp-editar" data-id="${t.id}">Editar</button><button class="peq" data-acao="acesso" data-tipo="totp" data-id="${t.id}">Acessos</button>${botoesStatus('totp', t)}<button class="peq perigo" data-acao="excluir" data-tipo="totp" data-id="${t.id}">Excluir</button></td></tr>`
    })
    return `<table class="tabela"><thead><tr><th>Nome</th><th>Conta</th><th>Formato</th><th>Usada em</th><th>Status</th><th>Quem usa</th><th></th></tr></thead><tbody>${linhas.join('') || '<tr><td colspan="7" class="vazio">Nenhuma conta 2FA</td></tr>'}</tbody></table>`
  }
  function totpForm(t = {}) {
    const nova = !t.id
    modal({ titulo: nova ? 'Nova conta 2FA' : `Editar · ${t.name}`, campos: [
      { html: `<div class="linha2">${campoTexto({ nome: 'name', rotulo: 'Nome (sistema)', valor: t.name, obrigatorio: true, placeholder: 'Eproc/TJSP' })}${campoTexto({ nome: 'account_name', rotulo: 'Conta (quem)', valor: t.account_name, placeholder: 'Débora' })}</div>` },
      { nome: 'entrada', rotulo: nova ? 'Seed (chave do QR code) ou link otpauth://' : 'Nova seed ou link otpauth:// (deixe em branco para manter a atual)', tipo: 'textarea', linhas: 2, obrigatorio: nova, placeholder: 'ABCD EFGH IJKL MNOP…  ou  otpauth://totp/…', ajuda: 'No tribunal, ao ativar o 2FA, escolha "não consigo ler o QR code" para ver a chave em texto. Ou envie a imagem do QR code: <input type="file" id="qr" accept="image/*" style="display:inline;width:auto">' },
      { html: '<details><summary class="mini">Formato avançado (quase nunca muda)</summary><div class="linha2" style="margin-top:8px"><div class="campo"><label>Dígitos</label><select name="digits"><option>6</option><option>7</option><option>8</option></select></div><div class="campo"><label>Período</label><select name="period"><option>30</option><option>60</option></select></div></div><div class="campo"><label>Algoritmo</label><select name="algorithm"><option>SHA1</option><option>SHA256</option><option>SHA512</option></select></div></details>' },
    ], aoSalvar: async (d) => {
      const r = await admin({ acao: 'totp.salvar', id: t.id, ...d })
      toast(nova ? 'Conta 2FA cadastrada' : 'Conta 2FA atualizada')
      await recarregarTela()
      const depois = () => nova && editarAcesso('totp', { id: r.id }, d.name, [])
      if (r.codigo) mostrarCodigo(r, d.name).addEventListener('close', depois)
      else depois()
    }, aoAbrir: (dlg) => {
      if (!nova) { $('[name=digits]', dlg).value = t.digits; $('[name=period]', dlg).value = t.period; $('[name=algorithm]', dlg).value = t.algorithm }
      $('#qr', dlg).onchange = async (e) => {
        const f = e.target.files[0]; if (!f) return
        try {
          const img = await createImageBitmap(f)
          const cv = document.createElement('canvas'); cv.width = img.width; cv.height = img.height
          const cx = cv.getContext('2d'); cx.drawImage(img, 0, 0)
          const r = window.jsQR?.(cx.getImageData(0, 0, cv.width, cv.height).data, cv.width, cv.height)
          if (!r?.data?.startsWith('otpauth://')) throw new Error('Não achei um QR code de 2FA nessa imagem')
          $('[name=entrada]', dlg).value = r.data
          toast('QR code lido')
        } catch (err) { toast(err.message, true) }
      }
    } })
  }
  function mostrarCodigo(r, nome) {
    const dlg = modal({ titulo: `Código atual · ${nome}`, html: `<div class="codigo" id="cod">${esc(r.codigo)}</div><p class="mini" style="text-align:center">troca em <span id="rest">${r.restante}</span> s · confira com o que o tribunal aceita</p>` })
    let rest = r.restante
    const iv = setInterval(() => { rest--; const el = $('#rest', dlg); if (!el || rest <= 0) { clearInterval(iv); if (el) el.textContent = 'expirou' } else el.textContent = rest }, 1000)
    dlg.addEventListener('close', () => clearInterval(iv))
    return dlg
  }

  // ---- certificados ----
  const telaCerts = () => barra('<button class="primario" data-acao="cert-novo">+ Enviar certificado</button>', 'Filtrar por nome ou titular') + '<div id="lista">' + listaCerts() + '</div>'
  function listaCerts() {
    const linhas = E.certs.filter((c) => bate(c.name, c.subject_cn)).map((c) => {
      const dias = Math.ceil((new Date(c.not_after) - Date.now()) / 864e5)
      return `<tr class="${c.revoked_at ? 'inativo' : ''}">
      <td>${esc(c.name)}</td><td>${esc(c.subject_cn || '—')}<div class="mini">${esc(c.issuer_cn || '')}</div></td>
      <td>${fmtDia(c.not_after)} ${dias < 0 ? '<span class="tag erro">vencido</span>' : dias < 30 ? `<span class="tag aviso">${dias} dias</span>` : ''}</td>
      <td>${tagStatus(c)}</td><td>${tagsAcesso(c.certificate_access)}</td>
      <td class="acoes"><button class="peq" data-acao="acesso" data-tipo="certificado" data-id="${c.id}">Acessos</button>${botoesStatus('certificado', c)}<button class="peq perigo" data-acao="excluir" data-tipo="certificado" data-id="${c.id}">Excluir</button></td></tr>`
    })
    return `<table class="tabela"><thead><tr><th>Nome</th><th>Titular</th><th>Validade</th><th>Status</th><th>Quem usa</th><th></th></tr></thead><tbody>${linhas.join('') || '<tr><td colspan="6" class="vazio">Nenhum certificado</td></tr>'}</tbody></table>`
  }
  const lerArquivo = (f, modo) => new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(r.result); r.onerror = rej; modo === 'texto' ? r.readAsText(f) : r.readAsDataURL(f) })
  function certNovo() {
    modal({ titulo: 'Enviar certificado A1', campos: [
      { nome: 'name', rotulo: 'Nome (como aparece na extensão)', obrigatorio: true, placeholder: 'Dra. Débora' },
      { html: '<div class="campo"><label>Arquivo .pfx / .p12</label><input type="file" name="pfx" accept=".pfx,.p12" required></div>' },
      { nome: 'senha', rotulo: 'Senha do certificado', tipo: 'password', obrigatorio: true, ajuda: 'Vai criptografada para o servidor; o arquivo e a senha nunca voltam para o navegador.' },
      { html: '<div class="campo"><label>Cadeia de certificação (opcional)</label><input type="file" name="cadeia" accept=".pem,.cer,.crt,.txt"><div class="ajuda">Só se o .pfx vier sem as ACs intermediárias (PEM). O servidor avisa se faltar.</div></div>' },
    ], botao: 'Enviar', aoSalvar: async (d, dlg) => {
      const pfx = $('[name=pfx]', dlg).files[0]
      if (!pfx) throw new Error('Escolha o arquivo .pfx')
      if (pfx.size > 1_000_000) throw new Error('Arquivo grande demais para um .pfx')
      const cad = $('[name=cadeia]', dlg).files[0]
      const r = await admin({ acao: 'certificado.salvar', name: d.name, senha: d.senha, pfx_b64: (await lerArquivo(pfx)).split(',')[1], chain_pem: cad ? await lerArquivo(cad, 'texto') : null })
      toast(`Certificado de ${r.subject_cn} salvo${r.cadeia_completa ? '' : ' (cadeia incompleta: envie as ACs)'}`, !r.cadeia_completa)
      await recarregarTela()
      editarAcesso('certificado', { id: r.id }, d.name, [])
    } })
  }

  // ---- portais ----
  const telaPortais = () => barra('<button class="primario" data-acao="portal-novo">+ Novo portal</button>', 'Filtrar por tribunal ou sistema') + '<div id="lista">' + listaPortais() + '</div>'
  function listaPortais() {
    const linhas = E.portais.filter((p) => bate(p.name, p.id, p.system, p.tribunal)).map((p) => `<tr class="${p.active ? '' : 'inativo'}">
      <td>${esc(p.name)}<div class="mini mono">${esc(p.id)}</div></td><td><span class="tag">${esc(p.system)}</span></td>
      <td class="mini"><a href="${esc(p.login_url)}" target="_blank" rel="noopener">${esc(p.login_url.replace(/^https:\/\//, '').slice(0, 50))}</a></td>
      <td class="mini">${(p.hosts || []).map(esc).join('<br>')}</td>
      <td class="mini">${E.credenciais.filter((c) => c.portal_id === p.id).length || ''}</td>
      <td class="acoes"><button class="peq" data-acao="portal-editar" data-id="${p.id}">Editar</button></td></tr>`)
    return `<table class="tabela"><thead><tr><th>Portal</th><th>Sistema</th><th>Página de login</th><th>Hosts</th><th>Logins</th><th></th></tr></thead><tbody>${linhas.join('') || '<tr><td colspan="6" class="vazio">Nenhum portal</td></tr>'}</tbody></table>`
  }
  function portalForm(p = {}) {
    const novo = !p.id
    modal({ titulo: novo ? 'Novo portal' : `Editar · ${p.name}`, campos: [
      { html: `<div class="linha2"><div class="campo"><label>Identificador</label><input name="id" value="${esc(p.id)}" ${novo ? '' : 'readonly'} required pattern="[a-z0-9-]{3,60}" placeholder="tjmt-pje-1g"><div class="ajuda">tribunal-sistema-grau, minúsculas</div></div>${campoTexto({ nome: 'tribunal', rotulo: 'Tribunal', valor: p.tribunal, obrigatorio: true, placeholder: 'TJMT' })}</div>` },
      { nome: 'name', rotulo: 'Nome', valor: p.name, obrigatorio: true, placeholder: 'TJMT (PJE) - 1º Grau' },
      { html: `<div class="linha2"><div class="campo"><label>Sistema</label><select name="system">${['pje', 'eproc', 'esaj', 'projudi', 'pdpj', 'portal'].map((s) => `<option ${s === p.system ? 'selected' : ''}>${s}</option>`).join('')}</select></div><div class="campo"><label>Grau</label><select name="grau"><option value="">—</option><option ${p.grau === '1' ? 'selected' : ''}>1</option><option ${p.grau === '2' ? 'selected' : ''}>2</option></select></div></div>` },
      { nome: 'login_url', rotulo: 'Página de login', tipo: 'url', valor: p.login_url, obrigatorio: true, placeholder: 'https://pje.tjmt.jus.br/pje/login.seam' },
      { nome: 'hosts', rotulo: 'Hosts onde a extensão pode preencher (um por linha)', tipo: 'textarea', valor: (p.hosts || []).join('\n'), obrigatorio: true, ajuda: 'Inclua o host do SSO quando o login é feito em outro endereço (ex.: sso.cloud.pje.jus.br).' },
      { nome: 'active', tipo: 'checkbox', valor: p.active ?? true, texto: 'Ativo (aparece na extensão)' },
    ], aoSalvar: async (d) => {
      await admin({ acao: 'portal.salvar', ...d })
      toast(novo ? 'Portal cadastrado' : 'Portal atualizado'); await recarregarTela()
    } })
  }

  // ---- registro ----
  function telaRegistro() {
    return `<div class="barra"><select id="reg-pessoa" style="width:240px"><option value="">Todas as pessoas</option>${E.pessoas.map((p) => `<option value="${p.user_id}">${esc(p.email)}</option>`).join('')}</select>
      <select id="reg-tipo" style="width:200px"><option value="">Tudo</option><option value="login">Logins nos tribunais</option><option value="2fa">Códigos 2FA</option><option value="cert">Assinaturas A1</option><option value="painel">Alterações no painel</option></select>
      <input id="reg-texto" class="filtro" placeholder="Filtrar por tribunal, host, IP, ação…"><span class="espaco"></span><button data-acao="reg-recarregar">Atualizar</button></div><div id="lista" class="carregando">Carregando…</div>`
  }
  let registro = []
  async function carregarRegistro() {
    const el = $('#tela')
    try {
      const [cred, totp, cert, adm] = await Promise.all([
        rest('credential_usage_log?select=id,created_at,etapa,host,ok,erro,ip,user_id,credentials(portal_id,login,holder_name)&order=created_at.desc&limit=300'),
        rest('totp_usage_log?select=id,created_at,ok,erro,ip,user_id,totp_secrets(name,account_name)&order=created_at.desc&limit=200'),
        rest('certificate_usage_log?select=id,created_at,system,servidor,ok,erro,ip,user_id,certificates(name)&order=created_at.desc&limit=200'),
        rest(`admin_log?select=id,created_at,user_id,acao,alvo,detalhes,ip&team_id=eq.${E.equipe.id}&order=created_at.desc&limit=300`),
      ])
      registro = [
        ...cred.map((r) => ({ tipo: 'login', data: r.created_at, user_id: r.user_id, ip: r.ip, ok: r.ok, erro: r.erro, oque: `${r.etapa === 'codigo' ? 'Código 2FA para' : 'Login em'} ${nomePortal(r.credentials?.portal_id)}`, detalhe: `${r.credentials?.holder_name ?? ''} ${r.credentials?.login ?? ''} · ${r.host ?? ''}` })),
        ...totp.map((r) => ({ tipo: '2fa', data: r.created_at, user_id: r.user_id, ip: r.ip, ok: r.ok, erro: r.erro === 'painel' ? null : r.erro, oque: `Código 2FA · ${[r.totp_secrets?.name, r.totp_secrets?.account_name].filter(Boolean).join(' — ')}`, detalhe: r.erro === 'painel' ? 'pelo painel' : 'pela extensão' })),
        ...cert.map((r) => ({ tipo: 'cert', data: r.created_at, user_id: r.user_id, ip: r.ip, ok: r.ok, erro: r.erro, oque: `Assinatura de login · ${r.certificates?.name ?? ''}`, detalhe: `${r.system ?? ''} · ${r.servidor ?? ''}` })),
        ...adm.map((r) => ({ tipo: 'painel', data: r.created_at, user_id: r.user_id, ip: r.ip, ok: true, oque: `${NOMES_ACAO[r.acao] ?? r.acao} · ${r.alvo ?? ''}`, detalhe: r.detalhes ? Object.entries(r.detalhes).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`).join(' · ') : '' })),
      ].sort((a, b) => (a.data < b.data ? 1 : -1))
    } catch (e) { $('#lista', el).innerHTML = `<div class="vazio">${esc(e.message)}</div>`; return }
    const desenhar = () => {
      const p = $('#reg-pessoa', el)?.value, t = $('#reg-tipo', el)?.value, x = $('#reg-texto', el)?.value
      const linhas = registro.filter((r) => (!p || r.user_id === p) && (!t || r.tipo === t) && (!x || norm(`${r.oque} ${r.detalhe} ${r.erro ?? ''} ${r.ip ?? ''}`).includes(norm(x)))).slice(0, 500)
      $('#lista', el).className = ''
      $('#lista', el).innerHTML = `<table class="tabela"><thead><tr><th>Quando</th><th>Quem</th><th>IP</th><th>O quê</th><th>Detalhe</th><th>Resultado</th></tr></thead><tbody>${linhas.map((r) => `<tr><td class="mini">${fmtData(r.data)}</td><td>${esc(emailDe(r.user_id))}</td><td class="mono mini">${esc(r.ip || '—')}</td><td>${esc(r.oque)}</td><td class="mini">${esc(r.detalhe)}</td><td>${r.ok ? '<span class="tag ok">ok</span>' : `<span class="tag erro" title="${esc(r.erro)}">falhou</span> <span class="mini">${esc(r.erro ?? '')}</span>`}</td></tr>`).join('') || '<tr><td colspan="6" class="vazio">Nada registrado</td></tr>'}</tbody></table>`
    }
    ;['#reg-pessoa', '#reg-tipo'].forEach((s) => { const e = $(s, el); if (e) e.onchange = desenhar })
    const tx = $('#reg-texto', el); if (tx) tx.oninput = desenhar
    desenhar()
  }
  const NOMES_ACAO = { 'pessoa.criar': 'Pessoa criada', 'pessoa.atualizar': 'Pessoa alterada', 'pessoa.senha': 'Senha redefinida', 'pessoa.remover': 'Pessoa removida', 'credencial.salvar': 'Credencial salva', 'credencial.excluir': 'Credencial excluída', 'totp.salvar': '2FA salvo', 'totp.excluir': '2FA excluído', 'certificado.salvar': 'Certificado enviado', 'certificado.excluir': 'Certificado excluído', 'status.definir': 'Ativado/desativado', 'acesso.definir': 'Acessos definidos', 'portal.salvar': 'Portal salvo' }

  async function ultimasAcoes() {
    const el = $('#ultimas'); if (!el) return
    try {
      const adm = await rest(`admin_log?select=created_at,user_id,acao,alvo&team_id=eq.${E.equipe.id}&order=created_at.desc&limit=8`)
      el.className = ''
      el.innerHTML = adm.length ? `<table class="tabela">${adm.map((r) => `<tr><td class="mini">${fmtData(r.created_at)}</td><td>${esc(emailDe(r.user_id))}</td><td>${esc(NOMES_ACAO[r.acao] ?? r.acao)} · ${esc(r.alvo ?? '')}</td></tr>`).join('')}</table><p class="mini"><a href="#registro">Ver o registro completo</a></p>` : '<div class="vazio">Nenhuma ação ainda</div>'
    } catch (e) { el.textContent = e.message }
  }

  // ---------------------------------------------------------------------------
  // ações dos botões
  // ---------------------------------------------------------------------------
  const ROTULOS = { credencial: (r) => `${nomePortal(r.portal_id)} · ${r.login}`, totp: (r) => [r.name, r.account_name].filter(Boolean).join(' — '), certificado: (r) => r.name }
  const LISTAS = { credencial: () => E.credenciais, totp: () => E.totps, certificado: () => E.certs }
  const ACESSOS = { credencial: 'credential_access', totp: 'totp_access', certificado: 'certificate_access' }
  async function acao(d) {
    try {
      const reg = d.tipo && LISTAS[d.tipo] ? LISTAS[d.tipo]().find((r) => r.id === d.id) : null
      switch (d.acao) {
        case 'pessoa-nova': return pessoaNova()
        case 'pessoa-editar': return pessoaEditar(pessoa(d.id))
        case 'pessoa-senha': return pessoaSenha(pessoa(d.id))
        case 'pessoa-remover': return await pessoaRemover(pessoa(d.id))
        case 'cred-nova': return credForm()
        case 'cred-editar': return credForm(E.credenciais.find((c) => c.id === d.id))
        case 'totp-nova': return totpForm()
        case 'totp-editar': return totpForm(E.totps.find((t) => t.id === d.id))
        case 'totp-codigo': { const t = E.totps.find((t) => t.id === d.id); return mostrarCodigo(await admin({ acao: 'totp.codigo', id: d.id }), ROTULOS.totp(t)) }
        case 'cert-novo': return certNovo()
        case 'portal-novo': return portalForm()
        case 'portal-editar': return portalForm(E.portais.find((p) => p.id === d.id))
        case 'acesso': return editarAcesso(d.tipo, reg, ROTULOS[d.tipo](reg), reg[ACESSOS[d.tipo]] || [])
        case 'status': {
          const ativar = d.ativo === '1'
          if (!ativar && !(await confirmar('Desativar', `Desativar <b>${esc(ROTULOS[d.tipo](reg))}</b>? Ninguém consegue mais usar até reativar. Nada é apagado.`, 'Desativar'))) return
          await admin({ acao: 'status.definir', tipo: d.tipo, id: d.id, ativo: ativar })
          toast(ativar ? 'Reativado' : 'Desativado'); return await recarregarTela()
        }
        case 'excluir': {
          if (!(await confirmar('Excluir de vez', `Excluir <b>${esc(ROTULOS[d.tipo](reg))}</b>? Isso apaga o registro e os acessos. Se for só pausar, use "Desativar".`, 'Excluir'))) return
          await admin({ acao: `${d.tipo}.excluir`, id: d.id })
          toast('Excluído'); return await recarregarTela()
        }
        case 'reg-recarregar': return carregarRegistro()
      }
    } catch (e) { toast(e.message || String(e), true) }
  }

  // ---------------------------------------------------------------------------
  // login
  // ---------------------------------------------------------------------------
  function telaLogin(msg = '') {
    app.className = 'login'
    app.innerHTML = `<form><h1 class="marca">Key<b>Trust</b></h1><p class="sub">Painel administrativo da equipe</p>
      <div class="erro-form" ${msg ? 'style="display:block"' : ''}>${esc(msg)}</div>
      <div class="campo"><label>E-mail</label><input name="email" type="email" required autocomplete="username"></div>
      <div class="campo"><label>Senha</label><input name="senha" type="password" required autocomplete="current-password"></div>
      <button class="primario" style="width:100%;padding:10px">Entrar</button>
      <p class="mini" style="margin-top:14px">É a mesma conta da extensão. Só quem administra a equipe entra aqui.</p></form>`
    const form = $('form', app)
    form.onsubmit = async (e) => {
      e.preventDefault()
      const b = $('button', form); b.disabled = true
      try { guardar(await auth('password', { email: form.email.value.trim(), password: form.senha.value })); await iniciar() }
      catch (err) { $('.erro-form', form).textContent = err.message; $('.erro-form', form).style.display = 'block'; b.disabled = false }
    }
  }

  async function iniciar() {
    if (!(await sessaoValida())) return telaLogin()
    try {
      await carregarEquipe()
    } catch (e) {
      guardar(null)
      return telaLogin(e.message)
    }
    layout()
    await irPara(location.hash.slice(1) || 'resumo')
  }
  window.addEventListener('hashchange', () => { if (E.equipe) irPara(location.hash.slice(1)) })
  iniciar()
})()
