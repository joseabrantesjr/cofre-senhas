"""Rotas HTTP. Contrato completo em docs/api.md."""
from __future__ import annotations

import hmac
import json
import secrets
import time
import uuid
from functools import wraps
from typing import Any, Callable

from flask import (Flask, Response, abort, current_app, flash, g, jsonify, make_response, redirect,
                   render_template, request, session, url_for)

from cofre import crypto, db, generator, service, store

SID_COOKIE = "sid"
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; "
       "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


def ctx() -> Any:
    return current_app.extensions["cofre"]


def get_conn():
    if "conn" not in g:
        g.conn = db.connect(ctx().settings.db_path)
    return g.conn


def client_ip() -> str:
    return request.remote_addr or "unknown"


def csrf_token() -> str:
    token = session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf"] = token
    return str(token)


def wants_json() -> bool:
    return request.headers.get("X-Requested-With") == "fetch"


def json_error(code: str, message: str, status: int) -> tuple[Response, int]:
    return jsonify(error={"code": code, "message": message}), status


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if g.sess is None:
            if wants_json():
                return json_error("unauthenticated", "Sessão expirada. Entre novamente.", 401)
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapper


def _set_sid_cookie(resp: Response, sid: str) -> None:
    resp.set_cookie(SID_COOKIE, sid, httponly=True, secure=ctx().settings.cookie_secure,
                    samesite="Strict", path="/")


def register(app: Flask) -> None:
    app.jinja_env.globals["csrf_token"] = csrf_token

    # ------------------------------------------------------------ hooks
    @app.before_request
    def _start() -> None:
        g.t0 = time.perf_counter()
        g.request_id = uuid.uuid4().hex[:12]

    @app.before_request
    def _csrf_protect() -> None:
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            sent = (request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or "").encode()
            expected = str(session.get("csrf", "")).encode()
            if not expected or not hmac.compare_digest(sent, expected):
                abort(400)

    @app.before_request
    def _load_session() -> None:
        sess = ctx().sessions.get(request.cookies.get(SID_COOKIE))
        g.sess = sess
        g.sid = request.cookies.get(SID_COOKIE) if sess else None

    @app.after_request
    def _headers(resp: Response) -> Response:
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.is_secure:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        if not request.path.startswith("/static/"):
            resp.headers["Cache-Control"] = "no-store"
        ms = round((time.perf_counter() - g.get("t0", time.perf_counter())) * 1000, 1)
        app.logger.info("request", extra={"request_id": g.get("request_id"), "method": request.method,
                                          "path": request.path, "status": resp.status_code, "ms": ms})
        return resp

    @app.teardown_appcontext
    def _close(_exc: BaseException | None) -> None:
        conn = g.pop("conn", None)
        if conn is not None:
            conn.close()

    # ------------------------------------------------------------ erros
    def _error(code: int, title: str, message: str) -> Any:
        if wants_json():
            return json_error(str(code), message, code)
        return render_template("error.html", code=code, title=title, message=message), code

    @app.errorhandler(400)
    def _e400(_e: Exception) -> Any:
        return _error(400, "Requisição inválida",
                      "A requisição não pôde ser validada. Recarregue a página e tente novamente.")

    @app.errorhandler(404)
    def _e404(_e: Exception) -> Any:
        return _error(404, "Não encontrado", "A página ou o item solicitado não existe.")

    @app.errorhandler(405)
    def _e405(_e: Exception) -> Any:
        return _error(405, "Método não permitido", "Esta ação não é permitida nesta página.")

    @app.errorhandler(413)
    def _e413(_e: Exception) -> Any:
        return _error(413, "Conteúdo grande demais", "O conteúdo enviado excede o limite permitido.")

    @app.errorhandler(429)
    def _e429(_e: Exception) -> Any:
        return _error(429, "Muitas tentativas", "Aguarde um minuto antes de tentar novamente.")

    @app.errorhandler(crypto.CryptoError)
    def _ecrypto(_e: Exception) -> Any:
        app.logger.error("falha de criptografia", exc_info=True)
        return _error(500, "Erro interno", "Não foi possível abrir este item com segurança.")

    @app.errorhandler(500)
    def _e500(_e: Exception) -> Any:
        return _error(500, "Erro interno", "Ocorreu um erro inesperado. Nenhum detalhe técnico é exibido.")

    # ------------------------------------------------------------ saúde e páginas públicas
    @app.get("/healthz")
    def healthz() -> Any:
        return jsonify(status="ok", version=ctx().settings.version)

    @app.get("/privacy")
    def privacy() -> Any:
        return render_template("privacy.html")

    # ------------------------------------------------------------ setup e autenticação
    @app.route("/setup", methods=["GET", "POST"])
    def setup() -> Any:
        conn = get_conn()
        if store.count_users(conn) > 0:
            abort(404)
        if request.method == "POST":
            email = request.form.get("email", "")
            password = request.form.get("password", "")
            if password != request.form.get("confirm", ""):
                flash("A confirmação não confere com a senha mestra.", "danger")
                return render_template("setup.html", email=email), 400
            try:
                user_id = service.register_user(conn, ctx().settings, email, password)
            except service.ValidationError as exc:
                flash(str(exc), "danger")
                return render_template("setup.html", email=email), 400
            service.audit(conn, ctx().settings, user_id, "setup", client_ip())
            flash("Cofre criado. Entre com sua senha mestra.", "success")
            return redirect(url_for("login"))
        return render_template("setup.html", email="")

    @app.route("/login", methods=["GET", "POST"])
    def login() -> Any:
        conn = get_conn()
        if store.count_users(conn) == 0:
            return redirect(url_for("setup"))
        if g.sess is not None:
            return redirect(url_for("index"))
        if request.method == "GET":
            return render_template("login.html", email="")
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        limiter = ctx().limiter
        if not (limiter.allow("ip:" + client_ip()) and limiter.allow("acct:" + email)):
            abort(429)
        try:
            user, dek = service.authenticate(conn, ctx().settings, email, password, client_ip())
        except service.Locked as exc:
            flash(str(exc), "danger")
            return render_template("login.html", email=email), 429
        except service.AuthError as exc:
            flash(str(exc), "danger")
            return render_template("login.html", email=email), 401
        sid = ctx().sessions.create(user["id"], dek)
        session.clear()
        csrf_token()
        resp = make_response(redirect(url_for("index")))
        _set_sid_cookie(resp, sid)
        return resp

    @app.post("/logout")
    @login_required
    def logout() -> Any:
        service.audit(get_conn(), ctx().settings, g.sess.user_id, "logout", client_ip())
        ctx().sessions.destroy(g.sid)
        session.clear()
        resp = make_response(redirect(url_for("login")))
        resp.delete_cookie(SID_COOKIE, path="/")
        return resp

    # ------------------------------------------------------------ itens
    @app.get("/")
    @login_required
    def index() -> Any:
        q = (request.args.get("q") or "").strip()[:100]
        items = store.list_items(get_conn(), g.sess.user_id, q or None)
        return render_template("list.html", items=items, q=q)

    @app.route("/items/new", methods=["GET", "POST"])
    @login_required
    def item_new() -> Any:
        if request.method == "POST":
            item = service.read_item_form(request.form)
            try:
                item_id = service.create_item(get_conn(), ctx().settings, g.sess.user_id, g.sess.dek,
                                              item, client_ip())
            except service.ValidationError as exc:
                flash(str(exc), "danger")
                return render_template("item_form.html", item=item, editing=False), 400
            flash("Item criado.", "success")
            return redirect(url_for("item_detail", item_id=item_id))
        return render_template("item_form.html", item=service.ItemInput("", "", "", "", ""), editing=False)

    @app.get("/items/<item_id>")
    @login_required
    def item_detail(item_id: str) -> Any:
        try:
            item = service.get_item_view(get_conn(), g.sess.user_id, g.sess.dek, item_id)
        except service.NotFound:
            abort(404)
        return render_template("item_detail.html", item=item)

    @app.post("/items/<item_id>/reveal")
    @login_required
    def item_reveal(item_id: str) -> Any:
        try:
            password = service.reveal_password(get_conn(), ctx().settings, g.sess.user_id, g.sess.dek,
                                               item_id, client_ip())
        except service.NotFound:
            return json_error("not_found", "Item não encontrado.", 404)
        return jsonify(password=password)

    @app.route("/items/<item_id>/edit", methods=["GET", "POST"])
    @login_required
    def item_edit(item_id: str) -> Any:
        conn = get_conn()
        try:
            current = service.get_item_view(conn, g.sess.user_id, g.sess.dek, item_id)
        except service.NotFound:
            abort(404)
        if request.method == "POST":
            item = service.read_item_form(request.form)
            try:
                service.update_item(conn, ctx().settings, g.sess.user_id, g.sess.dek, item_id, item, client_ip())
            except service.ValidationError as exc:
                flash(str(exc), "danger")
                return render_template("item_form.html", item=item, editing=True, item_id=item_id), 400
            flash("Item atualizado.", "success")
            return redirect(url_for("item_detail", item_id=current["id"]))
        item = service.ItemInput(current["name"], current["url"], current["username"], "", current["notes"])
        return render_template("item_form.html", item=item, editing=True, item_id=item_id)

    @app.post("/items/<item_id>/delete")
    @login_required
    def item_delete(item_id: str) -> Any:
        if request.form.get("confirm") != "yes":
            flash("Marque a confirmação para excluir o item.", "danger")
            return redirect(url_for("item_detail", item_id=item_id))
        try:
            service.delete_item(get_conn(), ctx().settings, g.sess.user_id, item_id, client_ip())
        except service.NotFound:
            abort(404)
        flash("Item excluído (permanece na lixeira por 30 dias).", "success")
        return redirect(url_for("index"))

    @app.post("/tools/generate")
    @login_required
    def tools_generate() -> Any:
        data = request.get_json(silent=True) or {}
        try:
            length = int(data.get("length", 20))
            classes = set(data.get("classes") or [])
            password = generator.generate(length, classes or None)
        except (ValueError, TypeError):
            return json_error("invalid", "Parâmetros inválidos (12 a 128 caracteres).", 422)
        return jsonify(password=password)

    # ------------------------------------------------------------ auditoria e conta
    @app.get("/audit")
    @login_required
    def audit_view() -> Any:
        return render_template("audit.html", events=store.list_audit(get_conn(), g.sess.user_id))

    @app.get("/account")
    @login_required
    def account() -> Any:
        return render_template("account.html")

    @app.post("/account/password")
    @login_required
    def account_password() -> Any:
        new = request.form.get("new_password", "")
        if new != request.form.get("confirm", ""):
            flash("A confirmação não confere com a nova senha.", "danger")
            return render_template("account.html"), 400
        try:
            service.change_master_password(get_conn(), ctx().settings, g.sess.user_id, g.sess.dek,
                                           request.form.get("current_password", ""), new, client_ip())
        except service.ServiceError as exc:
            flash(str(exc), "danger")
            return render_template("account.html"), 400
        ctx().sessions.destroy_user(g.sess.user_id, keep=g.sid)
        flash("Senha mestra alterada. Outras sessões foram encerradas.", "success")
        return redirect(url_for("account"))

    @app.get("/account/export")
    @login_required
    def account_export() -> Any:
        data = service.export_vault(get_conn(), ctx().settings, g.sess.user_id, client_ip())
        return Response(json.dumps(data, indent=2), mimetype="application/json",
                        headers={"Content-Disposition": "attachment; filename=cofre-export.json"})

    @app.post("/account/delete")
    @login_required
    def account_delete() -> Any:
        try:
            service.delete_account(get_conn(), g.sess.user_id, request.form.get("password", ""))
        except service.ServiceError as exc:
            flash(str(exc), "danger")
            return render_template("account.html"), 400
        ctx().sessions.destroy_user(g.sess.user_id)
        session.clear()
        resp = make_response(redirect(url_for("setup")))
        resp.delete_cookie(SID_COOKIE, path="/")
        return resp
