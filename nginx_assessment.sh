#!/bin/bash

# nginx_assessment.sh
# Script de Assessment de Segurança e Performance para NGINX
# Versão: 1.0

# Cores para output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Configurações
REPORT_FILE="/tmp/nginx_assessment_$(date +%Y%m%d_%H%M%S).txt"
CRITICAL_ISSUES=0
WARNING_ISSUES=0
INFO_ISSUES=0

# Função para logging
log_result() {
    local status=$1
    local message=$2
    local detail=$3
    
    case $status in
        "PASS")
            echo -e "  ${GREEN}[✓] $message${NC}" | tee -a $REPORT_FILE
            ;;
        "WARNING")
            echo -e "  ${YELLOW}[!] $message${NC}" | tee -a $REPORT_FILE
            ((WARNING_ISSUES++))
            ;;
        "CRITICAL")
            echo -e "  ${RED}[✗] $message${NC}" | tee -a $REPORT_FILE
            ((CRITICAL_ISSUES++))
            ;;
        "INFO")
            echo -e "  ${BLUE}[i] $message${NC}" | tee -a $REPORT_FILE
            ((INFO_ISSUES++))
            ;;
    esac
    
    if [[ -n "$detail" ]]; then
        echo "       $detail" | tee -a $REPORT_FILE
    fi
}

# Verificar se NGINX está instalado
check_nginx_installation() {
    echo -e "\n${BLUE}=== VERIFICAÇÃO DE INSTALAÇÃO ===${NC}" | tee -a $REPORT_FILE
    
    if command -v nginx >/dev/null 2>&1; then
        NGINX_VERSION=$(nginx -v 2>&1 | grep -o 'nginx/[0-9.]*')
        log_result "PASS" "NGINX instalado" "Versão: $NGINX_VERSION"
        
        # Verificar se a versão é atual
        CURRENT_VERSION=$(echo "$NGINX_VERSION" | cut -d'/' -f2)
        if [[ $(echo "$CURRENT_VERSION" | cut -d'.' -f2) -lt 20 ]]; then
            log_result "WARNING" "Versão do NGINX pode estar desatualizada" "Versão atual: $CURRENT_VERSION"
        fi
    else
        log_result "CRITICAL" "NGINX não encontrado"
        exit 1
    fi
}

# Análise de configuração básica
check_basic_configuration() {
    echo -e "\n${BLUE}=== CONFIGURAÇÃO BÁSICA ===${NC}" | tee -a $REPORT_FILE
    
    # Teste de configuração
    if nginx -t >/dev/null 2>&1; then
        log_result "PASS" "Configuração do NGINX válida"
    else
        log_result "CRITICAL" "Erro na configuração do NGINX"
        nginx -t 2>&1 | tee -a $REPORT_FILE
    fi
    
    # Verificar server_tokens
    if nginx -T 2>/dev/null | grep -q "server_tokens off"; then
        log_result "PASS" "Server tokens desabilitado"
    else
        log_result "WARNING" "Server tokens habilitado" "Recomenda-se desabilitar para ocultar versão"
    fi
    
    # Verificar user nginx
    NGINX_USER=$(nginx -T 2>/dev/null | grep "^user " | awk '{print $2}' | tr -d ';')
    if [[ "$NGINX_USER" == "nginx" ]] || [[ "$NGINX_USER" == "www-data" ]]; then
        log_result "PASS" "NGINX rodando com usuário não-privilegiado: $NGINX_USER"
    else
        log_result "WARNING" "NGINX pode estar rodando com usuário privilegiado: $NGINX_USER"
    fi
    
    # Verificar worker_processes
    WORKER_PROCESSES=$(nginx -T 2>/dev/null | grep "worker_processes" | awk '{print $2}' | tr -d ';')
    CPU_CORES=$(nproc)
    if [[ "$WORKER_PROCESSES" == "auto" ]] || [[ "$WORKER_PROCESSES" == "$CPU_CORES" ]]; then
        log_result "PASS" "Worker processes otimizado" "Configurado: $WORKER_PROCESSES, CPUs: $CPU_CORES"
    else
        log_result "INFO" "Worker processes pode ser otimizado" "Configurado: $WORKER_PROCESSES, CPUs disponíveis: $CPU_CORES"
    fi

	 # Verificar server blocks padrão
    if nginx -T 2>/dev/null | grep -q "listen .*default_server"; then
        log_result "WARNING" "Server block padrão habilitado" "Remova ou restrinja para evitar exposição desnecessária"
    else
        log_result "PASS" "Nenhum server block padrão habilitado"
    fi
}

# Verificações de segurança
check_security_configuration() {
    echo -e "\n${BLUE}=== CONFIGURAÇÃO DE SEGURANÇA ===${NC}" | tee -a $REPORT_FILE
    
    # Headers de segurança
    SECURITY_HEADERS=("X-Frame-Options" "X-XSS-Protection" "X-Content-Type-Options" "Strict-Transport-Security" "Referrer-Policy")
    
    for header in "${SECURITY_HEADERS[@]}"; do
        if nginx -T 2>/dev/null | grep -q "add_header $header"; then
            log_result "PASS" "Header de segurança configurado: $header"
        else
            log_result "WARNING" "Header de segurança ausente: $header"
        fi
    done
    
    # Verificar rate limiting
    if nginx -T 2>/dev/null | grep -q "limit_req_zone"; then
        log_result "PASS" "Rate limiting configurado"
    else
        log_result "WARNING" "Rate limiting não configurado"
    fi
    
    # Verificar SSL/TLS
    if nginx -T 2>/dev/null | grep -q "ssl_certificate"; then
        log_result "PASS" "SSL/TLS configurado"
        
        # Verificar protocolos TLS
        if nginx -T 2>/dev/null | grep "ssl_protocols" | grep -v "TLSv1 \|TLSv1.1"; then
            log_result "PASS" "Protocolos TLS seguros configurados"
        else
            log_result "WARNING" "Protocolos TLS inseguros podem estar habilitados"
        fi
        
        # Verificar SSL ciphers seguros
        if nginx -T 2>/dev/null | grep -q "ssl_ciphers.*ECDHE"; then
            log_result "PASS" "SSL ciphers seguros configurados"
        else
            log_result "WARNING" "SSL ciphers podem não estar otimizados para segurança"
        fi
        
        # Verificar ssl_prefer_server_ciphers
        if nginx -T 2>/dev/null | grep -q "ssl_prefer_server_ciphers on"; then
            log_result "PASS" "SSL prefer server ciphers habilitado"
        else
            log_result "WARNING" "SSL prefer server ciphers não configurado"
        fi
        
        # Verificar DH parameters
        if nginx -T 2>/dev/null | grep -q "ssl_dhparam"; then
            log_result "PASS" "DH parameters configurados"
        else
            log_result "WARNING" "DH parameters não configurados (vulnerável a ataques Logjam)"
        fi
        
        # Verificar OCSP stapling
        if nginx -T 2>/dev/null | grep -q "ssl_stapling on"; then
            log_result "PASS" "OCSP stapling habilitado"
        else
            log_result "INFO" "OCSP stapling não configurado"
        fi
        
        # Verificar SSL session settings
        if nginx -T 2>/dev/null | grep -q "ssl_session_cache"; then
            log_result "PASS" "SSL session cache configurado"
        else
            log_result "INFO" "SSL session cache não configurado"
        fi
        
        # Verificar HSTS
        if nginx -T 2>/dev/null | grep -q "Strict-Transport-Security"; then
            HSTS_VALUE=$(nginx -T 2>/dev/null | grep "Strict-Transport-Security" | head -1)
            if echo "$HSTS_VALUE" | grep -q "includeSubDomains"; then
                log_result "PASS" "HSTS configurado com includeSubDomains"
            else
                log_result "WARNING" "HSTS configurado mas sem includeSubDomains"
            fi
        else
            log_result "WARNING" "HSTS não configurado"
        fi
    else
        log_result "INFO" "SSL/TLS não configurado (pode ser intencional)"
    fi
    
    # Verificar métodos HTTP permitidos
    if nginx -T 2>/dev/null | grep -q "limit_except"; then
        log_result "PASS" "Restrição de métodos HTTP configurada"
    else
        log_result "INFO" "Métodos HTTP não restringidos"
    fi

    # Verificar autoindex (listagem de diretórios)
    if nginx -T 2>/dev/null | grep -q "autoindex on"; then
        log_result "CRITICAL" "Autoindex habilitado" "Listagem de diretórios pode expor arquivos sensíveis"
    else
        log_result "PASS" "Autoindex desabilitado"
    fi

    # Verificar restrição de upload de arquivos perigosos
    if nginx -T 2>/dev/null | grep -q "deny .*\.php"; then
        log_result "PASS" "Upload de arquivos PHP restrito"
    else
        log_result "INFO" "Nenhuma restrição explícita para upload de arquivos PHP"
    fi

    # Verificar proteção contra spoofing de headers HTTP
    if nginx -T 2>/dev/null | grep -q "proxy_set_header Host"; then
        log_result "PASS" "proxy_set_header Host configurado"
    else
        log_result "INFO" "proxy_set_header Host não configurado (relevante para proxy)"
    fi

    # Verificar uso seguro de alias
    if nginx -T 2>/dev/null | grep -q "alias"; then
        if nginx -T 2>/dev/null | grep "alias" | grep -v "/$"; then
            log_result "WARNING" "Uso potencialmente inseguro de alias" "Recomenda-se terminar alias com '/' para evitar path traversal"
        else
            log_result "PASS" "Alias configurado corretamente"
        fi
    fi

    # Verificar redirecionamento HTTP para HTTPS
    if nginx -T 2>/dev/null | grep -q "listen 80"; then
        if nginx -T 2>/dev/null | grep -q "return 301 https"; then
            log_result "PASS" "Redirecionamento HTTP para HTTPS configurado"
        else
            log_result "WARNING" "HTTP habilitado sem redirecionamento para HTTPS"
        fi
    fi

    # Verificar flags de segurança em cookies
    if nginx -T 2>/dev/null | grep -q "add_header Set-Cookie"; then
        if nginx -T 2>/dev/null | grep "add_header Set-Cookie" | grep -q "HttpOnly"; then
            log_result "PASS" "Flag HttpOnly configurada em cookies"
        else
            log_result "WARNING" "Flag HttpOnly não configurada em cookies"
        fi
        if nginx -T 2>/dev/null | grep "add_header Set-Cookie" | grep -q "Secure"; then
            log_result "PASS" "Flag Secure configurada em cookies"
        else
            log_result "WARNING" "Flag Secure não configurada em cookies"
        fi
    fi
    
    # Verificar Content Security Policy
    if nginx -T 2>/dev/null | grep -q "Content-Security-Policy"; then
        log_result "PASS" "Content Security Policy configurado"
    else
        log_result "WARNING" "Content Security Policy não configurado"
    fi
    
    # Verificar bloqueio de IPs suspeitos
    if nginx -T 2>/dev/null | grep -q "deny "; then
        log_result "PASS" "Bloqueio de IPs configurado"
    else
        log_result "INFO" "Nenhum bloqueio de IP configurado"
    fi
    
    # Verificar configuração de proxy (se aplicável)
    if nginx -T 2>/dev/null | grep -q "proxy_pass"; then
        if nginx -T 2>/dev/null | grep -q "proxy_hide_header"; then
            log_result "PASS" "Headers do backend ocultados"
        else
            log_result "WARNING" "Headers do backend podem estar sendo expostos"
        fi
        
        if nginx -T 2>/dev/null | grep -q "proxy_set_header X-Real-IP"; then
            log_result "PASS" "IP real configurado no proxy"
        else
            log_result "WARNING" "IP real não configurado no proxy"
        fi
    fi
}

# Verificações de performance
check_performance_configuration() {
    echo -e "\n${BLUE}=== CONFIGURAÇÃO DE PERFORMANCE ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar gzip
    if nginx -T 2>/dev/null | grep -q "gzip on"; then
        log_result "PASS" "Compressão gzip habilitada"
    else
        log_result "WARNING" "Compressão gzip não habilitada"
    fi
    
    # Verificar keepalive
    if nginx -T 2>/dev/null | grep -q "keepalive_timeout"; then
        KEEPALIVE=$(nginx -T 2>/dev/null | grep "keepalive_timeout" | awk '{print $2}' | tr -d ';')
        log_result "PASS" "Keepalive configurado" "Timeout: $KEEPALIVE"
    else
        log_result "INFO" "Keepalive não explicitamente configurado"
    fi
    
    # Verificar sendfile
    if nginx -T 2>/dev/null | grep -q "sendfile on"; then
        log_result "PASS" "Sendfile habilitado"
    else
        log_result "WARNING" "Sendfile não habilitado"
    fi
    
    # Verificar client_max_body_size
    if nginx -T 2>/dev/null | grep -q "client_max_body_size"; then
        BODY_SIZE=$(nginx -T 2>/dev/null | grep "client_max_body_size" | awk '{print $2}' | tr -d ';')
        log_result "PASS" "Tamanho máximo do body configurado" "Limite: $BODY_SIZE"
    else
        log_result "INFO" "Tamanho máximo do body usando padrão (1m)"
    fi
    
    # Verificar HTTP/2
    if nginx -T 2>/dev/null | grep -q "http2"; then
        log_result "PASS" "HTTP/2 habilitado"
    else
        log_result "INFO" "HTTP/2 não configurado"
    fi
}

# Verificar logs e monitoramento
check_logging_monitoring() {
    echo -e "\n${BLUE}=== LOGS E MONITORAMENTO ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar access log
    if nginx -T 2>/dev/null | grep -q "access_log"; then
        ACCESS_LOG=$(nginx -T 2>/dev/null | grep "access_log" | head -1 | awk '{print $2}' | tr -d ';')
        log_result "PASS" "Access log configurado" "Local: $ACCESS_LOG"
        
        # Verificar se o arquivo existe e é gravável
        if [[ -f "$ACCESS_LOG" ]]; then
            log_result "PASS" "Arquivo de access log existe"
        else
            log_result "WARNING" "Arquivo de access log não encontrado"
        fi
    else
        log_result "WARNING" "Access log não configurado"
    fi
    
    # Verificar error log
    if nginx -T 2>/dev/null | grep -q "error_log"; then
        ERROR_LOG=$(nginx -T 2>/dev/null | grep "error_log" | head -1 | awk '{print $2}' | tr -d ';')
        log_result "PASS" "Error log configurado" "Local: $ERROR_LOG"
    else
        log_result "WARNING" "Error log não configurado"
    fi
    
    # Verificar stub_status
    if nginx -T 2>/dev/null | grep -q "stub_status"; then
        log_result "PASS" "Status monitoring habilitado"
    else
        log_result "INFO" "Status monitoring não configurado"
    fi
    
    # Verificar log rotation
    if [[ -f "/etc/logrotate.d/nginx" ]]; then
        log_result "PASS" "Log rotation configurado"
    else
        log_result "WARNING" "Log rotation não configurado"
    fi
}

# Verificar recursos do sistema
check_system_resources() {
    echo -e "\n${BLUE}=== RECURSOS DO SISTEMA ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar arquivos abertos
    NGINX_PID=$(pgrep nginx | head -1)
    if [[ -n "$NGINX_PID" ]]; then
        OPEN_FILES=$(lsof -p $NGINX_PID 2>/dev/null | wc -l)
        log_result "INFO" "Arquivos abertos pelo NGINX" "Quantidade: $OPEN_FILES"
    fi
    
    # Verificar conexões
    CONNECTIONS=$(netstat -an 2>/dev/null | grep ":80\|:443" | grep ESTABLISHED | wc -l)
    log_result "INFO" "Conexões ativas HTTP/HTTPS" "Quantidade: $CONNECTIONS"
    
    # Verificar uso de memória
    if command -v ps >/dev/null 2>&1; then
        MEMORY_USAGE=$(ps aux | grep nginx | grep -v grep | awk '{sum+=$6} END {print sum/1024}')
        log_result "INFO" "Uso de memória do NGINX" "Aproximadamente: ${MEMORY_USAGE}MB"
    fi
    
    # Verificar limites do sistema
    ULIMIT_N=$(ulimit -n)
    if [[ "$ULIMIT_N" -ge 65536 ]]; then
        log_result "PASS" "Limite de arquivos abertos adequado" "Limite: $ULIMIT_N"
    else
        log_result "WARNING" "Limite de arquivos abertos pode ser insuficiente" "Limite atual: $ULIMIT_N, recomendado: >= 65536"
    fi
}

# Verificar configurações de upstream
check_upstream_configuration() {
    echo -e "\n${BLUE}=== CONFIGURAÇÃO DE UPSTREAM ===${NC}" | tee -a $REPORT_FILE
    
    if nginx -T 2>/dev/null | grep -q "upstream"; then
        log_result "PASS" "Upstream configurado"
        
        # Verificar health checks
        if nginx -T 2>/dev/null | grep -q "health_check"; then
            log_result "PASS" "Health checks configurados"
        else
            log_result "INFO" "Health checks não configurados"
        fi
        
        # Verificar load balancing method
        if nginx -T 2>/dev/null | grep -q "least_conn\|ip_hash\|hash"; then
            log_result "PASS" "Método de load balancing configurado"
        else
            log_result "INFO" "Usando método round-robin padrão"
        fi
    else
        log_result "INFO" "Nenhum upstream configurado"
    fi
}

# Gerar relatório final
generate_final_report() {
    echo -e "\n${BLUE}=== RESUMO DO ASSESSMENT ===${NC}" | tee -a $REPORT_FILE
    echo "=============================" | tee -a $REPORT_FILE
    echo "Data: $(date)" | tee -a $REPORT_FILE
    echo "Hostname: $(hostname)" | tee -a $REPORT_FILE
    echo "NGINX Version: $NGINX_VERSION" | tee -a $REPORT_FILE
    echo "" | tee -a $REPORT_FILE
    echo "Resultados:" | tee -a $REPORT_FILE
    echo "- Problemas Críticos: $CRITICAL_ISSUES" | tee -a $REPORT_FILE
    echo "- Avisos: $WARNING_ISSUES" | tee -a $REPORT_FILE
    echo "- Informações: $INFO_ISSUES" | tee -a $REPORT_FILE
    echo "" | tee -a $REPORT_FILE
    
    if [[ $CRITICAL_ISSUES -gt 0 ]]; then
        echo -e "${RED}⚠️  ATENÇÃO: Foram encontrados $CRITICAL_ISSUES problemas críticos que requerem ação imediata!${NC}" | tee -a $REPORT_FILE
    elif [[ $WARNING_ISSUES -gt 0 ]]; then
        echo -e "${YELLOW}⚠️  Foram encontrados $WARNING_ISSUES avisos que devem ser revisados.${NC}" | tee -a $REPORT_FILE
    else
        echo -e "${GREEN}✅ Configuração do NGINX está em bom estado!${NC}" | tee -a $REPORT_FILE
    fi
    
    echo "" | tee -a $REPORT_FILE
    echo "Relatório completo salvo em: $REPORT_FILE" | tee -a $REPORT_FILE
}

# Verificações avançadas de segurança
check_advanced_security() {
    echo -e "\n${BLUE}=== VERIFICAÇÕES AVANÇADAS DE SEGURANÇA ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar configuração de timeouts para prevenir ataques Slowloris
    TIMEOUTS=("client_body_timeout" "client_header_timeout" "send_timeout")
    for timeout in "${TIMEOUTS[@]}"; do
        if nginx -T 2>/dev/null | grep -q "$timeout"; then
            TIMEOUT_VALUE=$(nginx -T 2>/dev/null | grep "$timeout" | head -1 | awk '{print $2}' | tr -d ';')
            log_result "PASS" "$timeout configurado" "Valor: $TIMEOUT_VALUE"
        else
            log_result "WARNING" "$timeout não configurado" "Pode ser vulnerável a ataques Slowloris"
        fi
    done
    
    # Verificar proteção contra buffer overflow
    BUFFER_CONFIGS=("client_body_buffer_size" "client_header_buffer_size" "large_client_header_buffers")
    for buffer in "${BUFFER_CONFIGS[@]}"; do
        if nginx -T 2>/dev/null | grep -q "$buffer"; then
            log_result "PASS" "$buffer configurado"
        else
            log_result "INFO" "$buffer usando valor padrão"
        fi
    done
    
    # Verificar arquivos de configuração sensíveis
    if nginx -T 2>/dev/null | grep -q "location.*\\.conf"; then
        log_result "WARNING" "Acesso a arquivos .conf pode estar permitido"
    else
        log_result "PASS" "Sem exposição aparente de arquivos .conf"
    fi
    
    # Verificar backup files
    if nginx -T 2>/dev/null | grep -q "location.*~"; then
        log_result "PASS" "Proteção contra arquivos de backup configurada"
    else
        log_result "WARNING" "Arquivos de backup podem estar acessíveis"
    fi
    
    # Verificar robots.txt security
    if nginx -T 2>/dev/null | grep -q "location.*robots.txt"; then
        log_result "PASS" "Robots.txt configurado"
    else
        log_result "INFO" "Robots.txt não configurado explicitamente"
    fi
    
    # Verificar log injection
    if nginx -T 2>/dev/null | grep "log_format" | grep -q '\$request\|\$uri'; then
        log_result "WARNING" "Possível vulnerabilidade de log injection" "Considere sanitizar variáveis nos logs"
    else
        log_result "PASS" "Formato de log parece seguro"
    fi
    
    # Verificar ModSecurity ou similar WAF
    if nginx -T 2>/dev/null | grep -q "modsecurity\|naxsi"; then
        log_result "PASS" "WAF (Web Application Firewall) detectado"
    else
        log_result "INFO" "Nenhum WAF detectado na configuração"
    fi
}

# Verificar segurança do sistema de arquivos
check_filesystem_security() {
    echo -e "\n${BLUE}=== SEGURANÇA DO SISTEMA DE ARQUIVOS ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar permissões do diretório de configuração
    NGINX_CONF_DIR="/etc/nginx"
    if [[ -d "$NGINX_CONF_DIR" ]]; then
        CONF_PERMS=$(stat -c "%a" "$NGINX_CONF_DIR" 2>/dev/null)
        if [[ "$CONF_PERMS" == "755" ]] || [[ "$CONF_PERMS" == "750" ]]; then
            log_result "PASS" "Permissões do diretório de configuração adequadas" "Permissões: $CONF_PERMS"
        else
            log_result "WARNING" "Permissões do diretório de configuração podem ser muito permissivas" "Permissões: $CONF_PERMS"
        fi
    fi
    
    # Verificar permissões dos arquivos de configuração
    NGINX_CONF="/etc/nginx/nginx.conf"
    if [[ -f "$NGINX_CONF" ]]; then
        CONF_FILE_PERMS=$(stat -c "%a" "$NGINX_CONF" 2>/dev/null)
        if [[ "$CONF_FILE_PERMS" == "644" ]] || [[ "$CONF_FILE_PERMS" == "640" ]]; then
            log_result "PASS" "Permissões do arquivo de configuração adequadas" "Permissões: $CONF_FILE_PERMS"
        else
            log_result "WARNING" "Permissões do arquivo de configuração podem ser inadequadas" "Permissões: $CONF_FILE_PERMS"
        fi
        
        # Verificar proprietário do arquivo
        CONF_OWNER=$(stat -c "%U" "$NGINX_CONF" 2>/dev/null)
        if [[ "$CONF_OWNER" == "root" ]]; then
            log_result "PASS" "Arquivo de configuração pertence ao root"
        else
            log_result "WARNING" "Arquivo de configuração não pertence ao root" "Proprietário: $CONF_OWNER"
        fi
    fi
    
    # Verificar DocumentRoot permissions
    DOC_ROOTS=$(nginx -T 2>/dev/null | grep -E "root\s+" | awk '{print $2}' | tr -d ';' | sort -u)
    while IFS= read -r doc_root; do
        if [[ -n "$doc_root" && -d "$doc_root" ]]; then
            DOC_PERMS=$(stat -c "%a" "$doc_root" 2>/dev/null)
            if [[ "$DOC_PERMS" =~ ^[0-7][0-7][0-5]$ ]]; then
                log_result "PASS" "Permissões do DocumentRoot adequadas" "Diretório: $doc_root, Permissões: $DOC_PERMS"
            else
                log_result "WARNING" "Permissões do DocumentRoot podem ser muito permissivas" "Diretório: $doc_root, Permissões: $DOC_PERMS"
            fi
        fi
    done <<< "$DOC_ROOTS"
    
    # Verificar arquivos de log
    LOG_FILES=$(nginx -T 2>/dev/null | grep -E "(access_log|error_log)" | awk '{print $2}' | tr -d ';' | grep -v "off" | sort -u)
    while IFS= read -r log_file; do
        if [[ -n "$log_file" && -f "$log_file" ]]; then
            LOG_PERMS=$(stat -c "%a" "$log_file" 2>/dev/null)
            if [[ "$LOG_PERMS" == "640" ]] || [[ "$LOG_PERMS" == "644" ]]; then
                log_result "PASS" "Permissões do arquivo de log adequadas" "Arquivo: $log_file, Permissões: $LOG_PERMS"
            else
                log_result "WARNING" "Permissões do arquivo de log podem ser inadequadas" "Arquivo: $log_file, Permissões: $LOG_PERMS"
            fi
        fi
    done <<< "$LOG_FILES"
    
    # Verificar se NGINX está rodando em chroot
    if ps aux | grep nginx | grep -q chroot; then
        log_result "PASS" "NGINX rodando em ambiente chroot"
    else
        log_result "INFO" "NGINX não está rodando em chroot"
    fi
}

# Verificar vazamento de informações
check_information_disclosure() {
    echo -e "\n${BLUE}=== VERIFICAÇÃO DE VAZAMENTO DE INFORMAÇÕES ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar se arquivos sensíveis estão protegidos
    SENSITIVE_FILES=("\.git" "\.svn" "\.env" "\.htaccess" "\.htpasswd" "config\.php" "wp-config\.php")
    
    for file_pattern in "${SENSITIVE_FILES[@]}"; do
        if nginx -T 2>/dev/null | grep -q "location.*$file_pattern.*deny"; then
            log_result "PASS" "Proteção configurada para arquivos $file_pattern"
        else
            log_result "WARNING" "Arquivos $file_pattern podem estar acessíveis"
        fi
    done
    
    # Verificar se páginas de erro personalizadas estão configuradas
    ERROR_PAGES=("404" "403" "500" "502" "503" "504")
    for error_code in "${ERROR_PAGES[@]}"; do
        if nginx -T 2>/dev/null | grep -q "error_page.*$error_code"; then
            log_result "PASS" "Página de erro personalizada configurada para $error_code"
        else
            log_result "INFO" "Página de erro padrão para código $error_code"
        fi
    done
    
    # Verificar se há exposição de status do servidor
    if nginx -T 2>/dev/null | grep -q "stub_status"; then
        if nginx -T 2>/dev/null | grep -A5 "stub_status" | grep -q "allow\|deny"; then
            log_result "PASS" "Status do servidor protegido por controle de acesso"
        else
            log_result "WARNING" "Status do servidor pode estar publicamente acessível"
        fi
    fi
    
    # Verificar proteção contra clickjacking
    if nginx -T 2>/dev/null | grep -q "X-Frame-Options.*DENY\|X-Frame-Options.*SAMEORIGIN"; then
        log_result "PASS" "Proteção contra clickjacking configurada"
    else
        log_result "WARNING" "Proteção contra clickjacking não configurada"
    fi
    
    # Verificar se há informações do sistema nos headers
    if nginx -T 2>/dev/null | grep -q "more_clear_headers.*Server"; then
        log_result "PASS" "Header Server removido"
    else
        log_result "INFO" "Header Server pode estar sendo enviado"
    fi
}

# Verificar proteção contra DoS
check_dos_protection() {
    echo -e "\n${BLUE}=== PROTEÇÃO CONTRA DOS/DDOS ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar rate limiting mais detalhado
    if nginx -T 2>/dev/null | grep -q "limit_req_zone"; then
        RATE_LIMIT_ZONES=$(nginx -T 2>/dev/null | grep "limit_req_zone" | wc -l)
        log_result "PASS" "Rate limiting configurado" "Zonas configuradas: $RATE_LIMIT_ZONES"
        
        # Verificar burst configuration
        if nginx -T 2>/dev/null | grep -q "limit_req.*burst"; then
            log_result "PASS" "Burst rate limiting configurado"
        else
            log_result "INFO" "Burst rate limiting não configurado"
        fi
    else
        log_result "WARNING" "Rate limiting não configurado"
    fi
    
    # Verificar connection limiting
    if nginx -T 2>/dev/null | grep -q "limit_conn_zone"; then
        log_result "PASS" "Connection limiting configurado"
    else
        log_result "WARNING" "Connection limiting não configurado"
    fi
    
    # Verificar worker_rlimit_nofile
    if nginx -T 2>/dev/null | grep -q "worker_rlimit_nofile"; then
        RLIMIT_VALUE=$(nginx -T 2>/dev/null | grep "worker_rlimit_nofile" | awk '{print $2}' | tr -d ';')
        log_result "PASS" "Worker rlimit nofile configurado" "Valor: $RLIMIT_VALUE"
    else
        log_result "INFO" "Worker rlimit nofile não configurado"
    fi
    
    # Verificar worker_connections
    if nginx -T 2>/dev/null | grep -q "worker_connections"; then
        WORKER_CONN=$(nginx -T 2>/dev/null | grep "worker_connections" | awk '{print $2}' | tr -d ';')
        if [[ "$WORKER_CONN" -ge 1024 ]]; then
            log_result "PASS" "Worker connections adequadamente configurado" "Valor: $WORKER_CONN"
        else
            log_result "WARNING" "Worker connections pode estar baixo para alta carga" "Valor: $WORKER_CONN"
        fi
    else
        log_result "INFO" "Worker connections usando valor padrão"
    fi
    
    # Verificar large client header buffers
    if nginx -T 2>/dev/null | grep -q "large_client_header_buffers"; then
        LARGE_BUFFERS=$(nginx -T 2>/dev/null | grep "large_client_header_buffers" | awk '{print $2" "$3}' | tr -d ';')
        log_result "PASS" "Large client header buffers configurado" "Valor: $LARGE_BUFFERS"
    else
        log_result "INFO" "Large client header buffers usando valor padrão"
    fi
}

# Função principal
main() {
    echo -e "${BLUE}NGINX Security and Performance Assessment${NC}"
    echo -e "${BLUE}=========================================${NC}"
    echo "Iniciando assessment em $(date)"
    echo ""
    
    # Verificar se é executado como root ou com sudo
    if [[ $EUID -ne 0 ]]; then
        echo -e "${YELLOW}Aviso: Algumas verificações podem falhar sem privilégios de root.${NC}"
        echo "Recomenda-se executar com sudo para resultados completos."
        echo ""
    fi
    
    # Executar todas as verificações
    check_nginx_installation
    check_basic_configuration
    check_security_configuration
    check_advanced_security
    check_filesystem_security
    check_information_disclosure
    check_dos_protection
    check_performance_configuration
    check_logging_monitoring
    check_system_resources
    check_upstream_configuration
    
    # Gerar relatório final
    generate_final_report
}

# Executar script
main "$@"
