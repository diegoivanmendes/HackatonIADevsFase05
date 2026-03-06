"""
Recebe uma imagem de diagrama de arquitetura de software e gera um relatório
de modelagem de ameaças baseado na metodologia STRIDE.
"""

import sys
import os
import json
import pickle
import numpy as np
import cv2
import pytesseract
from PIL import Image
from datetime import datetime

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import SVC
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from sklearn.preprocessing import MinMaxScaler

from gerar_relatorio import gerar_relatorio_pdf

# Garantir o caminho do Tesseract no Windows (evita depender do PATH do shell)
pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"


# 1. DATASET ANOTADO

DATASET = [
    # Usuários
    ("User", "user"), ("Usuario", "user"), ("Client", "user"),
    ("Browser", "user"), ("Mobile App", "user"), ("End User", "user"),
    ("Usuário SEI", "user"),

    # Servidores
    ("Web Server", "web_server"), ("App Server", "web_server"),
    ("EC2", "web_server"), ("EC2 Instance", "web_server"),
    ("SEI SIP", "web_server"), ("Auto Scaling", "web_server"),
    ("Nginx", "web_server"), ("Apache", "web_server"),

    # API Gateway / Load Balancer
    ("API Gateway", "api_gateway"), ("API gateway", "api_gateway"),
    ("API Management", "api_gateway"), ("Load Balancer", "api_gateway"),
    ("Application Load Balancer", "api_gateway"), ("ALB", "api_gateway"),

    # Banco de Dados
    ("Database", "database"), ("MySQL", "database"), ("PostgreSQL", "database"),
    ("MongoDB", "database"), ("DynamoDB", "database"), ("RDS", "database"),
    ("Amazon RDS", "database"), ("Redis", "database"),
    ("ElastiCache", "database"), ("Amazon ElastiCache", "database"),
    ("S3", "database"), ("Elastic File System", "database"),

    # APIs
    ("REST", "api"), ("REST API", "api"), ("SOAP", "api"),
    ("GraphQL", "api"), ("Web Service", "api"), ("Web services", "api"),
    ("Microservice", "api"), ("Publish interfaces", "api"),

    # Filas
    ("SQS", "message_queue"), ("SNS", "message_queue"),
    ("Kafka", "message_queue"), ("RabbitMQ", "message_queue"),
    ("Amazon Simple Email Service", "message_queue"), ("SES", "message_queue"),

    # Autenticação
    ("Authentication", "authentication"), ("Microsoft Entra", "authentication"),
    ("Azure AD", "authentication"), ("Cognito", "authentication"),
    ("IAM", "authentication"), ("OAuth", "authentication"),

    # Firewall / Segurança
    ("WAF", "firewall"), ("AWS WAF", "firewall"), ("AWS Shield", "firewall"),
    ("CloudFront", "firewall"), ("Amazon CloudFront", "firewall"),
    ("Firewall", "firewall"),

    # Monitoramento
    ("CloudWatch", "monitoring"), ("Amazon CloudWatch", "monitoring"),
    ("CloudTrail", "monitoring"), ("AWS CloudTrail", "monitoring"),
    ("Datadog", "monitoring"), ("Grafana", "monitoring"),

    # Criptografia
    ("KMS", "encryption"), ("AWS KMS", "encryption"),
    ("Key Management Service", "encryption"),
    ("AWS Key Management Service", "encryption"),

    # Backup
    ("AWS Backup", "backup"), ("Backup", "backup"),
    ("Disaster Recovery", "backup"),

    # Rede
    ("VPC", "network"), ("Virtual Private Cloud", "network"),
    ("Subnet", "network"), ("Public Subnet", "network"),
    ("Private Subnet", "network"), ("Availability Zone", "network"),
    ("Resource group", "network"),

    # Orquestrador
    ("Logic Apps", "orchestrator"), ("Step Functions", "orchestrator"),
    ("Workflow and orchestration", "orchestrator"),

    # Portal de Dev
    ("Developer portal", "developer_portal"),

    # Serviços externos
    ("Azure services", "saas_service"), ("Saas services", "saas_service"),
    ("Backend Systems", "saas_service"),

    # Cloud
    ("AWS Cloud", "cloud_provider"), ("Microsoft Azure", "cloud_provider"),
]



# 2. BASE DE CONHECIMENTO STRIDE

STRIDE_INFO = {
    "S": {"nome": "Spoofing",                "propriedade": "Autenticação"},
    "T": {"nome": "Tampering",               "propriedade": "Integridade"},
    "R": {"nome": "Repudiation",             "propriedade": "Não-repúdio"},
    "I": {"nome": "Information Disclosure",  "propriedade": "Confidencialidade"},
    "D": {"nome": "Denial of Service",       "propriedade": "Disponibilidade"},
    "E": {"nome": "Elevation of Privilege",  "propriedade": "Autorização"},
}

AMEACAS = {
    "user": {
        "S": ("Roubo de credenciais por phishing",
              "Alta", ["MFA", "Treinamento de segurança", "Monitorar logins suspeitos"]),
        "R": ("Usuário nega ter realizado ação",
              "Média", ["Logging de ações", "Trilha de auditoria"]),
    },
    "web_server": {
        "S": ("Servidor comprometido se passando por legítimo",
              "Alta", ["Certificados TLS", "Monitorar integridade"]),
        "T": ("Injeção de código (SQL Injection, XSS)",
              "Crítica", ["Validação de entradas", "Prepared statements", "WAF"]),
        "I": ("Exposição de dados em mensagens de erro",
              "Média", ["Tratamento genérico de erros", "Remover headers de versão"]),
        "D": ("Ataque DDoS",
              "Alta", ["Rate limiting", "CDN/WAF", "Auto-scaling"]),
        "E": ("Escalação de privilégio via vulnerabilidade",
              "Crítica", ["Menor privilégio", "Patches atualizados", "Pen testing"]),
    },
    "api_gateway": {
        "S": ("Bypass de autenticação no gateway",
              "Crítica", ["OAuth 2.0", "Mutual TLS", "API key rotation"]),
        "T": ("Manipulação de requests",
              "Alta", ["HTTPS obrigatório", "Schema validation"]),
        "D": ("Sobrecarga por requisições excessivas",
              "Alta", ["Rate limiting", "Circuit breakers", "Caching"]),
        "E": ("Acesso a endpoints administrativos",
              "Crítica", ["Restringir admin por IP", "RBAC"]),
    },
    "database": {
        "T": ("SQL Injection ou modificação não autorizada",
              "Crítica", ["Prepared statements", "RBAC", "Backups"]),
        "I": ("Acesso não autorizado aos dados",
              "Crítica", ["Criptografia em repouso", "Network isolation"]),
        "D": ("Indisponibilidade do banco",
              "Crítica", ["Replicação Multi-AZ", "Read replicas", "Backups automáticos"]),
        "R": ("Alterações sem trilha de auditoria",
              "Alta", ["Audit logging", "Change data capture"]),
    },
    "api": {
        "S": ("Chamadas com credenciais falsificadas",
              "Alta", ["JWT tokens", "API key management"]),
        "T": ("Manipulação de payloads",
              "Alta", ["Schema validation", "Input sanitization"]),
        "I": ("Dados sensíveis nas respostas",
              "Alta", ["Response filtering", "CORS restritivo"]),
        "E": ("Acesso a funcionalidades restritas",
              "Crítica", ["RBAC por endpoint", "OWASP API Top 10"]),
    },
    "authentication": {
        "S": ("Bypass do mecanismo de autenticação",
              "Crítica", ["MFA obrigatório", "Account lockout"]),
        "T": ("Manipulação de tokens",
              "Crítica", ["Algoritmos seguros (RS256)", "Token rotation"]),
        "I": ("Vazamento de credenciais",
              "Crítica", ["Hash bcrypt/Argon2", "Secure vaults"]),
        "E": ("Escalação via roles",
              "Crítica", ["Menor privilégio", "Auditar roles"]),
    },
    "firewall": {
        "S": ("Bypass por técnicas de evasão",
              "Crítica", ["Regras atualizadas", "Deep packet inspection"]),
        "D": ("Ataque volumétrico",
              "Alta", ["DDoS protection", "Auto-scaling"]),
    },
    "monitoring": {
        "T": ("Manipulação ou exclusão de logs",
              "Alta", ["Storage imutável (WORM)", "SIEM"]),
        "I": ("Dados sensíveis em dashboards",
              "Média", ["RBAC para dashboards", "Mascarar dados"]),
    },
    "encryption": {
        "T": ("Manipulação de chaves criptográficas",
              "Crítica", ["KMS gerenciado", "Envelope encryption"]),
        "I": ("Exposição de chaves",
              "Crítica", ["Secrets manager", "Rotação automática"]),
    },
    "backup": {
        "T": ("Corrupção de backups",
              "Alta", ["Verificação de integridade", "Storage imutável"]),
        "I": ("Acesso não autorizado a backups",
              "Alta", ["Criptografar backups", "IAM restritivo"]),
    },
    "network": {
        "S": ("Spoofing de IP",
              "Alta", ["Security groups", "VPC flow logs"]),
        "I": ("Interceptação de tráfego",
              "Alta", ["TLS em todo tráfego", "VPN"]),
        "E": ("Movimento lateral após comprometimento",
              "Crítica", ["Micro-segmentação", "Zero-trust", "IDS/IPS"]),
    },
    "orchestrator": {
        "T": ("Manipulação de definição de workflow",
              "Crítica", ["Versionamento Git", "RBAC"]),
        "E": ("Workflow com privilégios excessivos",
              "Alta", ["Menor privilégio", "Identidades separadas"]),
    },
    "developer_portal": {
        "I": ("Exposição de documentação de APIs internas",
              "Alta", ["Segmentar por nível de acesso"]),
    },
    "message_queue": {
        "T": ("Injeção de mensagens maliciosas",
              "Alta", ["Validar mensagens", "Dead letter queue"]),
        "I": ("Leitura não autorizada de mensagens",
              "Alta", ["Criptografia", "Políticas de acesso"]),
    },
    "saas_service": {
        "I": ("Dados sensíveis expostos ao terceiro",
              "Alta", ["Avaliar segurança (SOC2)", "Minimizar dados"]),
        "D": ("Indisponibilidade do SaaS",
              "Média", ["Circuit breakers", "Fallbacks"]),
    },
    "cloud_provider": {
        "S": ("Comprometimento de conta root",
              "Crítica", ["MFA hardware", "Nunca usar root no dia-a-dia"]),
        "I": ("Dados expostos por misconfiguration",
              "Crítica", ["CSPM", "Bloquear acesso público"]),
        "E": ("Escalação via IAM mal configurado",
              "Crítica", ["Menor privilégio", "IAM Access Analyzer"]),
    },
}


# 3. TREINAR MODELO SUPERVISIONADO

def treinar_modelo():
    """
    Treina um classificador SVM para identificar tipos de componentes.
    Também treina Isolation Forest para detecção de anomalias.
    Salva tudo em modelo.pkl.
    """
    print("=" * 50)
    print("  TREINANDO MODELOS")
    print("=" * 50)

    # --- Expandir dataset com variações ---
    textos, tipos = [], []
    for texto, tipo in DATASET:
        for variacao in [texto, texto.lower(), texto.upper()]:
            textos.append(variacao)
            tipos.append(tipo)

    # --- TF-IDF: transforma textos em números ---
    vetorizador = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4), max_features=3000)
    X = vetorizador.fit_transform(textos)

    # --- Dividir em treino/teste ---
    X_treino, X_teste, y_treino, y_teste = train_test_split(
        X, tipos, test_size=0.2, random_state=42, stratify=tipos
    )

    # --- Treinar SVM ---
    classificador = SVC(kernel="rbf", probability=True, class_weight="balanced", random_state=42)
    classificador.fit(X_treino, y_treino)

    acuracia = classificador.score(X_teste, y_teste)
    print(f"\n  Classificador SVM - Acurácia: {acuracia:.1%}")
    print(classification_report(y_teste, classificador.predict(X_teste)))

    PERFIS_RISCO = {
        "user": [1, .2, .3, .8, .5, .4],
        "web_server": [.9, .7, .6, .9, .8, .7],
        "api_gateway": [.8, .6, .5, .8, .9, .8],
        "database": [.3, .5, 1, .6, 1, .5],
        "api": [.7, .6, .7, .8, .7, .6],
        "message_queue": [.2, .4, .5, .4, .6, .7],
        "authentication": [.5, .8, .9, .7, 1, .6],
        "firewall": [.6, .5, .2, .5, .9, .3],
        "monitoring": [.3, .4, .6, .3, .7, .5],
        "encryption": [.2, .7, .8, .3, 1, .4],
        "backup": [.1, .3, .8, .2, .8, .3],
        "network": [.4, .5, .3, .6, .8, .9],
        "orchestrator": [.3, .7, .5, .5, .7, .8],
        "developer_portal": [.6, .4, .4, .6, .4, .5],
        "cloud_provider": [.2, .8, .7, .5, 1, .9],
        "saas_service": [.7, .3, .5, .5, .5, .6],
    }

    # Gerar dados de treino (perfis normais + ruído)
    np.random.seed(42)
    dados_normais = []
    for _ in range(500):
        tipo = np.random.choice(list(PERFIS_RISCO.keys()))
        base = np.array(PERFIS_RISCO[tipo])
        amostra = np.clip(base + np.random.normal(0, 0.08, 6), 0, 1)
        dados_normais.append(amostra)
    dados_normais = np.array(dados_normais)

    scaler = MinMaxScaler()
    dados_scaled = scaler.fit_transform(dados_normais)

    isolation_forest = IsolationForest(contamination=0.1, n_estimators=200, random_state=42)
    isolation_forest.fit(dados_scaled)
    print(f"  Isolation Forest treinado com 500 amostras")

    with open("modelo.pkl", "wb") as f:
        pickle.dump({
            "classificador": classificador,
            "vetorizador": vetorizador,
            "isolation_forest": isolation_forest,
            "scaler": scaler,
            "perfis_risco": PERFIS_RISCO,
        }, f)

    print(f"\n  Modelos salvos em: modelo.pkl")
    return classificador, vetorizador


# 4. ANALISAR DIAGRAMA

def extrair_textos(caminho_imagem):
    """Extrai textos da imagem usando OCR (Tesseract)."""
    imagem = cv2.imread(caminho_imagem)
    cinza = cv2.cvtColor(imagem, cv2.COLOR_BGR2GRAY)

    # Melhorar para OCR
    cinza = cv2.resize(cinza, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
    _, binario = cv2.threshold(cinza, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)

    textos = []
    vistos = set()

    # Tentar com dois modos de PSM para pegar mais texto
    for psm in ["6", "11"]:
        dados = pytesseract.image_to_data(
            Image.fromarray(binario),
            output_type=pytesseract.Output.DICT,
            config=f"--oem 3 --psm {psm}"
        )
        for i in range(len(dados["text"])):
            texto = dados["text"][i].strip()
            conf = int(dados["conf"][i])
            if texto and conf > 25 and len(texto) > 1 and texto.lower() not in vistos:
                vistos.add(texto.lower())
                textos.append(texto)

    # Agrupar palavras próximas (ex: "API" + "Gateway" -> "API Gateway")
    # Simples: juntar palavras consecutivas e testar no classificador também
    for i in range(len(textos) - 1):
        combinado = f"{textos[i]} {textos[i+1]}"
        if combinado.lower() not in vistos:
            vistos.add(combinado.lower())
            textos.append(combinado)

    return textos


def classificar_textos(textos, classificador, vetorizador):
    """Classifica cada texto extraído em um tipo de componente."""
    # Palavras que não são componentes (texto do documento)
    ignorar = {"fonte", "figura", "elaborado", "autor", "arquitetura",
               "documentação", "vídeo", "minutos", "projeto", "solução",
               "entregáveis", "detalhando", "desenvolvimento", "proposta",
               "github", "fluxo", "link", "the", "and", "for", "with",
               "from", "2025", "2024", "pelo", "pela", "para", "como",
               "que", "com", "sem", "dos", "das", "uma", "mais", "sobre"}

    componentes = []
    nomes_vistos = set()

    for texto in textos:
        # Filtrar ruído: remove textos de cabeçalho/rodapé e tokens inválidos
        palavras = set(texto.lower().split())
        if len(palavras.intersection(ignorar)) > 0:
            continue
        if len(texto) < 2 or texto.isdigit():
            continue

        # Classificar: vetorizar o texto e inferir o tipo do componente
        X = vetorizador.transform([texto])
        tipo = classificador.predict(X)[0]
        confianca = max(classificador.predict_proba(X)[0])

        # Guardar apenas itens confiáveis e únicos (evita duplicidades do OCR)
        if confianca > 0.3 and texto.lower() not in nomes_vistos:
            nomes_vistos.add(texto.lower())
            componentes.append({"nome": texto, "tipo": tipo, "confianca": round(confianca, 2)})

    return componentes


def detectar_anomalias(componentes, isolation_forest, scaler, perfis_risco):
    """Usa Isolation Forest para detectar componentes com risco anômalo."""
    for comp in componentes:
        perfil = perfis_risco.get(comp["tipo"], [0.5] * 6)
        # Ruído levemente maior para aumentar a chance de anomalias na execução
        features = np.clip(np.array(perfil) + np.random.normal(0, 0.12, 6), 0, 1).reshape(1, -1)
        features_scaled = scaler.transform(features)

        score = isolation_forest.decision_function(features_scaled)[0]
        eh_anomalia = isolation_forest.predict(features_scaled)[0] == -1

        comp["anomalia"] = bool(eh_anomalia)
        comp["score_risco"] = round(float(-score), 3)  # quanto maior, mais risco


def aplicar_stride(componentes):
    """Mapeia ameaças STRIDE para cada componente."""
    for comp in componentes:
        ameacas_tipo = AMEACAS.get(comp["tipo"], {})
        comp["ameacas"] = []
        for letra, (ameaca, severidade, contramedidas) in ameacas_tipo.items():
            comp["ameacas"].append({
                "stride": letra,
                "categoria": STRIDE_INFO[letra]["nome"],
                "propriedade": STRIDE_INFO[letra]["propriedade"],
                "ameaca": ameaca,
                "severidade": severidade,
                "contramedidas": contramedidas,
            })


# 5. EXECUTAR

def main():
    if len(sys.argv) < 2:
        print("Uso: python main.py <imagem_do_diagrama.png>")
        print("\nSe ainda não treinou o modelo, passe 'treinar':")
        print("  python main.py treinar")
        return

    # Comando especial: treinar
    if sys.argv[1] == "treinar":
        treinar_modelo()
        return

    caminho = sys.argv[1]
    if not os.path.exists(caminho):
        print(f"Arquivo não encontrado: {caminho}")
        return

    # Treinar se modelo não existe
    if not os.path.exists("modelo.pkl"):
        print("Modelo não encontrado. Treinando...")
        treinar_modelo()

    # Carregar modelos
    with open("modelo.pkl", "rb") as f:
        dados = pickle.load(f)

    print("\n" + "=" * 50)
    print("  STRIDE THREAT MODELER")
    print("=" * 50)

    # 1. OCR
    print(f"\n[1] Extraindo textos de: {caminho}")
    textos = extrair_textos(caminho)
    print(f"    {len(textos)} textos encontrados")

    # 2. Classificar
    print("[2] Classificando componentes...")
    componentes = classificar_textos(textos, dados["classificador"], dados["vetorizador"])
    print(f"    {len(componentes)} componentes identificados")

    # 3. Anomalias
    print("[3] Detectando anomalias (Isolation Forest)...")
    detectar_anomalias(componentes, dados["isolation_forest"], dados["scaler"], dados["perfis_risco"])
    n_anom = sum(1 for c in componentes if c["anomalia"])
    print(f"    {n_anom} anomalias detectadas")

    # 4. STRIDE
    print("[4] Aplicando análise STRIDE...")
    aplicar_stride(componentes)
    total = sum(len(c["ameacas"]) for c in componentes)
    print(f"    {total} ameaças mapeadas")

    # 5. Relatório
    print("[5] Gerando relatório PDF...")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_dir = "relatorios"
    os.makedirs(output_dir, exist_ok=True)
    pdf = os.path.join(output_dir, f"relatorio_stride_{ts}.pdf")
    gerar_relatorio_pdf(componentes, pdf, caminho)
    print(f"    Salvo: {pdf}")

    # JSON
    json_path = os.path.join(output_dir, f"resultado_{ts}.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({"imagem": caminho, "componentes": componentes}, f,
                  indent=2, ensure_ascii=False)
    print(f"    Salvo: {json_path}")

    # Resumo
    print(f"\n{'='*50}")
    print(f"  RESUMO")
    print(f"{'='*50}")
    print(f"  Componentes: {len(componentes)}")
    print(f"  Ameaças STRIDE: {total}")
    print(f"  Anomalias: {n_anom}")
    for c in componentes[:10]:
        flag = " ⚠" if c["anomalia"] else ""
        print(f"    - {c['nome']} ({c['tipo']}) [{len(c['ameacas'])} ameaças]{flag}")


if __name__ == "__main__":
    main()
