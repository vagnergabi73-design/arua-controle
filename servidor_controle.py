import hmac
import os
import secrets
from datetime import datetime, timezone
from flask import Flask, request, jsonify, render_template_string
import psycopg
from psycopg.rows import dict_row

app = Flask(__name__)

DATABASE_URL = (os.environ.get("DATABASE_URL") or "").strip()
if not DATABASE_URL:
    raise RuntimeError("Define a variável de ambiente DATABASE_URL para persistir as licenças.")

ADMIN_SENHA = (os.environ.get("ADMIN_SENHA") or "qazWSXedc").strip()
ONLINE_TIMEOUT_SEGUNDOS = 45
DOWNLOAD_URL = "https://github.com/user-attachments/files/36071457/VG.Script.zip"


def get_db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def init_db():
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS licencas (
                    id SERIAL PRIMARY KEY,
                    amigo TEXT NOT NULL,
                    chave TEXT UNIQUE NOT NULL,
                    ativo INTEGER NOT NULL DEFAULT 1,
                    hwid TEXT,
                    pc_nome TEXT,
                    ultimo_ping TEXT,
                    criado_em TEXT NOT NULL
                )
            """)
            cur.execute("SELECT COUNT(*) AS total FROM licencas")
            total = cur.fetchone()["total"]
            if total == 0:
                cur.execute(
                    """
                    INSERT INTO licencas (amigo, chave, ativo, criado_em)
                    VALUES (%s, %s, 1, %s)
                    """,
                    ("Amigo Teste", "ARUA-TESTE-1234", datetime.now(timezone.utc).isoformat()),
                )
        conn.commit()


init_db()


def agora_iso():
    return datetime.now(timezone.utc).isoformat()


def esta_online(ultimo_ping_str):
    if not ultimo_ping_str:
        return False
    try:
        dt = datetime.fromisoformat(ultimo_ping_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (datetime.now(timezone.utc) - dt).total_seconds()
        return delta <= ONLINE_TIMEOUT_SEGUNDOS
    except Exception:
        return False


def formatar_hora_local(iso_str):
    if not iso_str:
        return "Nunca"
    try:
        dt = datetime.fromisoformat(iso_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone().strftime("%d/%m %H:%M:%S")
    except Exception:
        return iso_str


def admin_autorizado(req):
    senha = (
        req.headers.get("X-Admin-Key")
        or req.args.get("admin_key")
        or (req.form.get("admin_key") if req.form else None)
    )
    if not senha:
        return False
    return hmac.compare_digest(senha.strip(), ADMIN_SENHA)


@app.post("/api/auth")
def api_auth():
    data = request.get_json(silent=True) or {}
    chave = (data.get("chave") or "").strip()
    hwid = (data.get("hwid") or "").strip()
    pc_nome = (data.get("pc_nome") or "").strip()

    if not chave:
        return jsonify({"ok": False, "motivo": "Informe uma chave de acesso."}), 400

    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM licencas WHERE chave = %s", (chave,))
            row = cur.fetchone()
            if not row:
                return jsonify({"ok": False, "motivo": "Chave inválida."}), 403

            if not row["ativo"]:
                return jsonify({"ok": False, "motivo": "Acesso desativado pelo administrador."}), 403

            hwid_salvo = row["hwid"]
            if hwid_salvo and hwid and hwid_salvo != hwid:
                return jsonify({"ok": False, "motivo": "Chave já vinculada a outro PC."}), 403

            novo_hwid = hwid_salvo or hwid
            ping = agora_iso()
            cur.execute(
                """
                UPDATE licencas
                SET hwid = %s, pc_nome = COALESCE(NULLIF(%s, ''), pc_nome), ultimo_ping = %s
                WHERE id = %s
                """,
                (novo_hwid, pc_nome, ping, row["id"]),
            )
        conn.commit()

    return jsonify({"ok": True, "amigo": row["amigo"], "intervalo_heartbeat": 20})


@app.post("/api/heartbeat")
def api_heartbeat():
    data = request.get_json(silent=True) or {}
    chave = (data.get("chave") or "").strip()
    hwid = (data.get("hwid") or "").strip()
    pc_nome = (data.get("pc_nome") or "").strip()

    if not chave:
        return jsonify({"ativo": False, "motivo": "Chave ausente."}), 401

    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM licencas WHERE chave = %s", (chave,))
            row = cur.fetchone()
            if not row:
                return jsonify({"ativo": False, "motivo": "Chave revogada."}), 403

            if row["hwid"] and hwid and row["hwid"] != hwid:
                return jsonify({"ativo": False, "motivo": "PC não autorizado."}), 403

            if not row["ativo"]:
                return jsonify({"ativo": False, "motivo": "Seu acesso foi desativado."}), 200

            cur.execute(
                """
                UPDATE licencas
                SET ultimo_ping = %s, pc_nome = COALESCE(NULLIF(%s, ''), pc_nome)
                WHERE id = %s
                """,
                (agora_iso(), pc_nome, row["id"]),
            )
        conn.commit()

    return jsonify({"ativo": True})


HTML_PAINEL = """
<!doctype html>
<html lang="pt-br">
<head>
  <meta charset="utf-8">
  <title>Arua Controle - Amigos</title>
  <style>
    body { font-family: Arial, sans-serif; background: #12151c; color: #eef2f7; margin: 0; padding: 24px; }
    .box { max-width: 980px; margin: 0 auto; background: #1c212c; padding: 24px; border-radius: 10px; }
    h1 { margin-top: 0; color: #ffd700; }
    input, button { padding: 9px 12px; border-radius: 6px; border: 1px solid #353e52; font-size: 14px; }
    input { background: #12151c; color: #fff; }
    button { cursor: pointer; font-weight: bold; background: #2b6cb0; color: #fff; border: none; }
    button:hover { filter: brightness(1.1); }
    .btn-on { background: #2f855a; }
    .btn-off { background: #c53030; }
    .btn-del { background: #4a5568; }
    .row-form { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 20px; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; }
    th, td { padding: 10px; text-align: left; border-bottom: 1px solid #2d3548; font-size: 14px; }
    .badge-on { color: #68d391; font-weight: bold; }
    .badge-off { color: #fc8181; font-weight: bold; }
    .online-dot { color: #48bb78; font-weight: bold; }
    .offline-dot { color: #a0aec0; }
    .muted { color: #a0aec0; font-size: 13px; }
  </style>
</head>
<body>
<div class="box">
  <h1>Painel de Controle — Arua Multitool</h1>
  <p class="muted">Veja quem está online, gere chaves para amigos e ative ou desative o acesso em tempo real.</p>

  <div class="row-form">
    <input id="adminKey" type="password" placeholder="Senha do Admin" value="">
    <button onclick="carregar()">Entrar / Atualizar</button>
    <a href="{{ download_url }}" target="_blank" rel="noopener" style="text-decoration:none;">
      <button type="button" class="btn-on">Baixar VG.Script.zip</button>
    </a>
  </div>

  <hr style="border-color:#2d3548; margin: 18px 0;">

  <h3>Nova Chave de Amigo</h3>
  <div class="row-form">
    <input id="amigoNome" type="text" placeholder="Nome do amigo (ex: João)">
    <input id="chaveCustom" type="text" placeholder="Chave (opcional, gera automático)">
    <button class="btn-on" onclick="criarLicenca()">+ Criar Chave</button>
  </div>

  <table>
    <thead>
      <tr>
        <th>Amigo</th>
        <th>Chave</th>
        <th>Conexão</th>
        <th>Acesso</th>
        <th>PC / HWID</th>
        <th>Último Ping</th>
        <th>Ações</th>
      </tr>
    </thead>
    <tbody id="lista"></tbody>
  </table>
</div>

<script>
const keyInput = document.getElementById("adminKey");
keyInput.value = localStorage.getItem("arua_admin_key") || "";

function headers() {
  localStorage.setItem("arua_admin_key", keyInput.value.trim());
  return { "Content-Type": "application/json", "X-Admin-Key": keyInput.value.trim() };
}

async function carregar() {
  const res = await fetch("/api/admin/licencas", { headers: headers() });
  if (res.status === 401) {
    alert("Senha de admin inválida.");
    return;
  }
  if (!res.ok) {
    alert("Erro no servidor ao carregar licenças (HTTP " + res.status + ").");
    return;
  }
  const items = await res.json();
  const tbody = document.getElementById("lista");
  tbody.innerHTML = "";

  for (const it of items) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><strong>${it.amigo}</strong></td>
      <td><code>${it.chave}</code></td>
      <td>${it.online ? '<span class="online-dot">● Online</span>' : '<span class="offline-dot">○ Offline</span>'}</td>
      <td>${it.ativo ? '<span class="badge-on">ATIVADO</span>' : '<span class="badge-off">DESATIVADO</span>'}</td>
      <td class="muted">${it.pc_nome || "-"}<br>${it.hwid ? it.hwid.slice(0, 12) + "..." : "sem PC"}</td>
      <td>${it.ultimo_ping_fmt}</td>
      <td>
        <button class="${it.ativo ? 'btn-off' : 'btn-on'}" onclick="toggleAtivo(${it.id})">
          ${it.ativo ? 'Desativar' : 'Ativar'}
        </button>
        <button class="btn-del" onclick="resetHwid(${it.id})" title="Liberar troca de PC">Reset PC</button>
        <button class="btn-del" onclick="excluir(${it.id})">Excluir</button>
      </td>
    `;
    tbody.appendChild(tr);
  }
}

async function criarLicenca() {
  const amigo = document.getElementById("amigoNome").value.trim();
  const chave = document.getElementById("chaveCustom").value.trim();
  if (!amigo) return alert("Digite o nome do amigo.");

  const res = await fetch("/api/admin/licencas", {
    method: "POST",
    headers: headers(),
    body: JSON.stringify({ amigo, chave })
  });
  const data = await res.json();
  if (!res.ok) return alert(data.erro || "Erro ao criar.");

  document.getElementById("amigoNome").value = "";
  document.getElementById("chaveCustom").value = "";
  alert("Chave criada: " + data.chave);
  carregar();
}

async function toggleAtivo(id) {
  await fetch(`/api/admin/licencas/${id}/toggle`, { method: "POST", headers: headers() });
  carregar();
}

async function resetHwid(id) {
  await fetch(`/api/admin/licencas/${id}/reset-hwid`, { method: "POST", headers: headers() });
  carregar();
}

async function excluir(id) {
  if (!confirm("Remover esta chave?")) return;
  await fetch(`/api/admin/licencas/${id}`, { method: "DELETE", headers: headers() });
  carregar();
}

if (keyInput.value) carregar();
setInterval(() => { if (keyInput.value) carregar(); }, 10000);
</script>
</body>
</html>
"""


@app.get("/")
def painel():
    return render_template_string(HTML_PAINEL, download_url=DOWNLOAD_URL)


@app.get("/api/admin/licencas")
def admin_listar():
    if not admin_autorizado(request):
        return jsonify({"erro": "Não autorizado"}), 401
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM licencas ORDER BY id DESC")
            rows = cur.fetchall()
    resultado = []
    for r in rows:
        d = dict(r)
        d["online"] = esta_online(r["ultimo_ping"])
        d["ultimo_ping_fmt"] = formatar_hora_local(r["ultimo_ping"])
        resultado.append(d)
    return jsonify(resultado)


@app.post("/api/admin/licencas")
def admin_criar():
    if not admin_autorizado(request):
        return jsonify({"erro": "Não autorizado"}), 401
    data = request.get_json(silent=True) or {}
    amigo = (data.get("amigo") or "").strip()
    chave = (data.get("chave") or "").strip()
    if not amigo:
        return jsonify({"erro": "Nome do amigo obrigatório"}), 400
    if not chave:
        chave = "ARUA-" + secrets.token_hex(4).upper()

    with get_db() as conn:
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO licencas (amigo, chave, ativo, criado_em) VALUES (%s, %s, 1, %s)",
                    (amigo, chave, agora_iso()),
                )
            conn.commit()
        except psycopg.IntegrityError:
            conn.rollback()
            return jsonify({"erro": "Essa chave já existe."}), 400

    return jsonify({"ok": True, "chave": chave}), 201


@app.post("/api/admin/licencas/<int:lic_id>/toggle")
def admin_toggle(lic_id):
    if not admin_autorizado(request):
        return jsonify({"erro": "Não autorizado"}), 401
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT ativo FROM licencas WHERE id = %s", (lic_id,))
            row = cur.fetchone()
            if not row:
                return jsonify({"erro": "Não encontrada"}), 404
            novo_status = 0 if row["ativo"] else 1
            cur.execute("UPDATE licencas SET ativo = %s WHERE id = %s", (novo_status, lic_id))
        conn.commit()
    return jsonify({"ok": True, "ativo": bool(novo_status)})


@app.post("/api/admin/licencas/<int:lic_id>/reset-hwid")
def admin_reset_hwid(lic_id):
    if not admin_autorizado(request):
        return jsonify({"erro": "Não autorizado"}), 401
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE licencas SET hwid = NULL WHERE id = %s", (lic_id,))
        conn.commit()
    return jsonify({"ok": True})


@app.delete("/api/admin/licencas/<int:lic_id>")
def admin_excluir(lic_id):
    if not admin_autorizado(request):
        return jsonify({"erro": "Não autorizado"}), 401
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM licencas WHERE id = %s", (lic_id,))
        conn.commit()
    return jsonify({"ok": True})


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=False)
