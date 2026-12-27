import gradio as gr
import spaces
from fastapi import FastAPI
from fastapi.middleware.wsgi import WSGIMiddleware
import uvicorn

from alltool import app as flask_app


@spaces.GPU(duration=5)
def gpu_ping():
    return "ok"


with gr.Blocks(title="All Tool") as demo:
    gr.Markdown("# All Tool\nMở trang chính tại `/` để dùng bộ công cụ DNS / SSL / Email.")
    btn = gr.Button("Kiểm tra ZeroGPU")
    out = gr.Textbox(label="Kết quả")
    btn.click(gpu_ping, outputs=out)

api = FastAPI()
api = gr.mount_gradio_app(api, demo, path="/gradio")
api.mount("/", WSGIMiddleware(flask_app))

if __name__ == "__main__":
    uvicorn.run(api, host="0.0.0.0", port=7860)
