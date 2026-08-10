from flask import render_template_string


def preview_message(request: object) -> str:
    template = request.form["template"]
    return render_template_string(template, account=request.user)
