# STRIDE Threat Modeler

Recebe imagem de diagrama de arquitetura e gera relatório STRIDE.

## Como rodar

```bash
pip install -r requirements.txt
python main.py treinar
python main.py diagrama.png
```

Precisa do Tesseract OCR instalado no sistema:
- Windows: https://github.com/UB-Mannheim/tesseract/wiki
- Mac: brew install tesseract  
- Linux: sudo apt install tesseract-ocr

## Arquivos
- `main.py` - Tudo: dataset, treino, OCR, classificação, STRIDE, anomalias
- `gerar_relatorio.py` - Geração do PDF
- `requirements.txt` - Dependências
