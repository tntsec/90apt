# 壁纸裁剪器

可在 GitHub Pages 运行的静态壁纸裁剪工具。

## 功能

- 上传 JPG / PNG / WEBP，或把图片拖进预览区
- 预设：720p、1080p、2K、4K、1920×720、1:1 1080
- 自定义宽高
- 拖动裁剪框、四角缩放（保持目标比例）
- 输出格式：JPEG / PNG / WebP（PNG 无损，其余可调质量）
- 压缩质量滑杆 10%–100%，切换格式或拖动滑块时**实时估算输出体积**，并给出相对原图的占比
- WebP 用缩略图先给近似值（`≈`）再精算覆盖，避免大图卡在"计算中"
- 触屏友好（Pointer Events）
- 保存下载为所选格式

## 本地打开

直接用浏览器打开 `index.html`，或起一个静态服务。

## 发布到 GitHub Pages

1. 把本仓库推到 GitHub
2. 仓库 Settings → Pages
3. Source 选 `Deploy from a branch`
4. Branch 选 `main` / `root`
5. 访问 `https://<用户名>.github.io/<仓库名>/`
