#!/bin/bash

# php_assessment.sh
# Script de Assessment de Segurança e Performance para PHP
# Versão: 1.0

# Cores para output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Configurações
REPORT_FILE="/tmp/php_assessment_$(date +%Y%m%d_%H%M%S).txt"
CRITICAL_ISSUES=0
WARNING_ISSUES=0
INFO_ISSUES=0

# Função para logging
log_result() {
    local status=$1
    local message=$2
    local detail=$3
    
    case $status in
        "CRITICAL")
            echo -e "${RED}[CRITICAL]${NC} $message" | tee -a $REPORT_FILE
            ((CRITICAL_ISSUES++))
            ;;
        "WARNING")
            echo -e "${YELLOW}[WARNING]${NC} $message" | tee -a $REPORT_FILE
            ((WARNING_ISSUES++))
            ;;
        "INFO")
            echo -e "${BLUE}[INFO]${NC} $message" | tee -a $REPORT_FILE
            ((INFO_ISSUES++))
            ;;
        "PASS")
            echo -e "${GREEN}[PASS]${NC} $message" | tee -a $REPORT_FILE
            ;;
    esac
    
    if [[ -n "$detail" ]]; then
        echo "       $detail" | tee -a $REPORT_FILE
    fi
}

# Verificar instalação do PHP
check_php_installation() {
    echo -e "\n${BLUE}=== VERIFICAÇÃO DE INSTALAÇÃO ===${NC}" | tee -a $REPORT_FILE
    
    if command -v php >/dev/null 2>&1; then
        PHP_VERSION=$(php -v | head -1 | cut -d' ' -f2)
        log_result "PASS" "PHP instalado" "Versão: $PHP_VERSION"
        
        # Verificar se é uma versão suportada
        PHP_MAJOR=$(echo $PHP_VERSION | cut -d'.' -f1)
        PHP_MINOR=$(echo $PHP_VERSION | cut -d'.' -f2)
        
        if [[ $PHP_MAJOR -ge 8 ]] || [[ $PHP_MAJOR -eq 7 && $PHP_MINOR -ge 4 ]]; then
            log_result "PASS" "Versão do PHP suportada"
        else
            log_result "CRITICAL" "Versão do PHP não suportada ou insegura" "Atualize para PHP 7.4+ ou 8.x"
        fi
        
        # Verificar extensões essenciais
        REQUIRED_EXTENSIONS=("openssl" "mbstring" "json" "curl" "zip")
        for ext in "${REQUIRED_EXTENSIONS[@]}"; do
            if php -m | grep -q "^$ext$"; then
                log_result "PASS" "Extensão essencial carregada: $ext"
            else
                log_result "WARNING" "Extensão essencial ausente: $ext"
            fi
        done
        
    else
        log_result "CRITICAL" "PHP não está instalado"
        exit 1
    fi
}

# Verificar PHP-FPM
check_php_fpm() {
    echo -e "\n${BLUE}=== VERIFICAÇÃO PHP-FPM ===${NC}" | tee -a $REPORT_FILE
    
    if command -v php-fpm >/dev/null 2>&1; then
        log_result "PASS" "PHP-FPM instalado"
        
        # Verificar se está rodando
        if pgrep -f php-fpm >/dev/null; then
            log_result "PASS" "PHP-FPM está rodando"
            
            # Verificar processos
            FPM_PROCESSES=$(pgrep -f php-fpm | wc -l)
            log_result "INFO" "Processos PHP-FPM ativos" "Quantidade: $FPM_PROCESSES"
        else
            log_result "CRITICAL" "PHP-FPM não está rodando"
        fi
        
        # Verificar configuração de pools
        FPM_POOL_DIR="/etc/php*/fpm/pool.d"
        if ls $FPM_POOL_DIR/*.conf >/dev/null 2>&1; then
            POOL_COUNT=$(ls $FPM_POOL_DIR/*.conf | wc -l)
            log_result "PASS" "Pools PHP-FPM configurados" "Quantidade: $POOL_COUNT"
        else
            log_result "WARNING" "Nenhum pool PHP-FPM encontrado"
        fi
        
    else
        log_result "INFO" "PHP-FPM não instalado (usando mod_php ou outro SAPI)"
    fi
}

# Verificar configurações de segurança
check_security_configuration() {
    echo -e "\n${BLUE}=== CONFIGURAÇÃO DE SEGURANÇA ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar funções perigosas
    DANGEROUS_FUNCTIONS=("exec" "shell_exec" "system" "passthru" "eval" "file_get_contents" "file_put_contents" "fopen" "fwrite" "fputs" "proc_open" "popen" "curl_exec" "curl_multi_exec" "parse_ini_file" "show_source")
    DISABLED_FUNCTIONS=$(php -r "echo ini_get('disable_functions');")
    
    for func in "${DANGEROUS_FUNCTIONS[@]}"; do
        if echo "$DISABLED_FUNCTIONS" | grep -q "$func"; then
            log_result "PASS" "Função perigosa desabilitada: $func"
        else
            log_result "WARNING" "Função perigosa habilitada: $func"
        fi
    done
    
    # Verificar disable_classes
    DISABLED_CLASSES=$(php -r "echo ini_get('disable_classes');")
    if [[ -n "$DISABLED_CLASSES" ]]; then
        log_result "PASS" "Classes desabilitadas configuradas" "Classes: $DISABLED_CLASSES"
    else
        log_result "INFO" "Nenhuma classe desabilitada"
    fi
    
    # Verificar expose_php
    EXPOSE_PHP=$(php -r "echo ini_get('expose_php') ? 'On' : 'Off';")
    if [[ "$EXPOSE_PHP" == "Off" ]]; then
        log_result "PASS" "expose_php desabilitado"
    else
        log_result "WARNING" "expose_php habilitado" "Desabilite para ocultar versão do PHP"
    fi
    
    # Verificar display_errors
    DISPLAY_ERRORS=$(php -r "echo ini_get('display_errors') ? 'On' : 'Off';")
    if [[ "$DISPLAY_ERRORS" == "Off" ]]; then
        log_result "PASS" "display_errors desabilitado"
    else
        log_result "CRITICAL" "display_errors habilitado" "Crítico para produção - pode vazar informações"
    fi
    
    # Verificar display_startup_errors
    DISPLAY_STARTUP_ERRORS=$(php -r "echo ini_get('display_startup_errors') ? 'On' : 'Off';")
    if [[ "$DISPLAY_STARTUP_ERRORS" == "Off" ]]; then
        log_result "PASS" "display_startup_errors desabilitado"
    else
        log_result "WARNING" "display_startup_errors habilitado" "Desabilite em produção"
    fi
    
    # Verificar log_errors
    LOG_ERRORS=$(php -r "echo ini_get('log_errors') ? 'On' : 'Off';")
    if [[ "$LOG_ERRORS" == "On" ]]; then
        log_result "PASS" "log_errors habilitado"
    else
        log_result "WARNING" "log_errors desabilitado" "Habilite para debugging seguro"
    fi
    
    # Verificar allow_url_fopen
    ALLOW_URL_FOPEN=$(php -r "echo ini_get('allow_url_fopen') ? 'On' : 'Off';")
    if [[ "$ALLOW_URL_FOPEN" == "Off" ]]; then
        log_result "PASS" "allow_url_fopen desabilitado"
    else
        log_result "WARNING" "allow_url_fopen habilitado" "Considere desabilitar por segurança"
    fi
    
    # Verificar allow_url_include
    ALLOW_URL_INCLUDE=$(php -r "echo ini_get('allow_url_include') ? 'On' : 'Off';")
    if [[ "$ALLOW_URL_INCLUDE" == "Off" ]]; then
        log_result "PASS" "allow_url_include desabilitado"
    else
        log_result "CRITICAL" "allow_url_include habilitado" "Desabilite imediatamente - alta vulnerabilidade"
    fi
    
    # Verificar auto_globals_jit
    AUTO_GLOBALS_JIT=$(php -r "echo ini_get('auto_globals_jit') ? 'On' : 'Off';")
    if [[ "$AUTO_GLOBALS_JIT" == "On" ]]; then
        log_result "PASS" "auto_globals_jit habilitado (melhor performance)"
    else
        log_result "INFO" "auto_globals_jit desabilitado"
    fi
    
    # Verificar open_basedir
    OPEN_BASEDIR=$(php -r "echo ini_get('open_basedir');")
    if [[ -n "$OPEN_BASEDIR" ]]; then
        log_result "PASS" "open_basedir configurado" "Valor: $OPEN_BASEDIR"
    else
        log_result "WARNING" "open_basedir não configurado" "Configure para restringir acesso a arquivos"
    fi
    
    # Verificar doc_root
    DOC_ROOT=$(php -r "echo ini_get('doc_root');")
    if [[ -n "$DOC_ROOT" ]]; then
        log_result "PASS" "doc_root configurado" "Valor: $DOC_ROOT"
    else
        log_result "INFO" "doc_root não configurado"
    fi
    
    # Verificar session.cookie_httponly
    SESSION_HTTPONLY=$(php -r "echo ini_get('session.cookie_httponly') ? 'On' : 'Off';")
    if [[ "$SESSION_HTTPONLY" == "On" ]]; then
        log_result "PASS" "session.cookie_httponly habilitado"
    else
        log_result "WARNING" "session.cookie_httponly desabilitado" "Habilite para prevenir XSS"
    fi
    
    # Verificar session.cookie_secure
    SESSION_SECURE=$(php -r "echo ini_get('session.cookie_secure') ? 'On' : 'Off';")
    if [[ "$SESSION_SECURE" == "On" ]]; then
        log_result "PASS" "session.cookie_secure habilitado"
    else
        log_result "INFO" "session.cookie_secure desabilitado" "Habilite se usar HTTPS"
    fi
    
    # Verificar session.cookie_samesite
    SESSION_SAMESITE=$(php -r "echo ini_get('session.cookie_samesite');")
    if [[ "$SESSION_SAMESITE" == "Strict" ]] || [[ "$SESSION_SAMESITE" == "Lax" ]]; then
        log_result "PASS" "session.cookie_samesite configurado" "Valor: $SESSION_SAMESITE"
    else
        log_result "WARNING" "session.cookie_samesite não configurado adequadamente" "Configure como 'Strict' ou 'Lax'"
    fi
    
    # Verificar session.use_strict_mode
    SESSION_STRICT_MODE=$(php -r "echo ini_get('session.use_strict_mode') ? 'On' : 'Off';")
    if [[ "$SESSION_STRICT_MODE" == "On" ]]; then
        log_result "PASS" "session.use_strict_mode habilitado"
    else
        log_result "WARNING" "session.use_strict_mode desabilitado" "Habilite para prevenir session fixation"
    fi
    
    # Verificar session.sid_length
    SESSION_SID_LENGTH=$(php -r "echo ini_get('session.sid_length');")
    if [[ $SESSION_SID_LENGTH -ge 32 ]]; then
        log_result "PASS" "session.sid_length adequado" "Valor: $SESSION_SID_LENGTH"
    else
        log_result "WARNING" "session.sid_length muito baixo" "Valor: $SESSION_SID_LENGTH, recomendado: >= 32"
    fi
    
    # Verificar session.sid_bits_per_character
    SESSION_SID_BITS=$(php -r "echo ini_get('session.sid_bits_per_character');")
    if [[ $SESSION_SID_BITS -ge 5 ]]; then
        log_result "PASS" "session.sid_bits_per_character adequado" "Valor: $SESSION_SID_BITS"
    else
        log_result "WARNING" "session.sid_bits_per_character baixo" "Valor: $SESSION_SID_BITS, recomendado: >= 5"
    fi
}

# Verificar configurações de performance
check_performance_configuration() {
    echo -e "\n${BLUE}=== CONFIGURAÇÃO DE PERFORMANCE ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar OPcache
    if php -m | grep -q "Zend OPcache"; then
        log_result "PASS" "OPcache instalado"
        
        OPCACHE_ENABLED=$(php -r "echo ini_get('opcache.enable') ? 'On' : 'Off';")
        if [[ "$OPCACHE_ENABLED" == "On" ]]; then
            log_result "PASS" "OPcache habilitado"
            
            # Verificar configurações do OPcache
            OPCACHE_MEMORY=$(php -r "echo ini_get('opcache.memory_consumption');")
            log_result "INFO" "OPcache memory consumption" "Valor: ${OPCACHE_MEMORY}MB"
            
            OPCACHE_FILES=$(php -r "echo ini_get('opcache.max_accelerated_files');")
            if [[ $OPCACHE_FILES -ge 4000 ]]; then
                log_result "PASS" "OPcache max_accelerated_files adequado" "Valor: $OPCACHE_FILES"
            else
                log_result "WARNING" "OPcache max_accelerated_files baixo" "Atual: $OPCACHE_FILES, recomendado: >= 4000"
            fi
            
        else
            log_result "WARNING" "OPcache desabilitado"
        fi
    else
        log_result "WARNING" "OPcache não instalado"
    fi
    
    # Verificar memory_limit
    MEMORY_LIMIT=$(php -r "echo ini_get('memory_limit');")
    log_result "INFO" "Memory limit configurado" "Valor: $MEMORY_LIMIT"
    
    # Verificar max_execution_time
    MAX_EXEC_TIME=$(php -r "echo ini_get('max_execution_time');")
    if [[ $MAX_EXEC_TIME -le 60 ]]; then
        log_result "PASS" "max_execution_time adequado" "Valor: ${MAX_EXEC_TIME}s"
    else
        log_result "INFO" "max_execution_time alto" "Valor: ${MAX_EXEC_TIME}s, considere reduzir"
    fi
    
    # Verificar upload settings
    MAX_FILE_SIZE=$(php -r "echo ini_get('upload_max_filesize');")
    POST_MAX_SIZE=$(php -r "echo ini_get('post_max_size');")
    log_result "INFO" "Configurações de upload" "Max file: $MAX_FILE_SIZE, Post max: $POST_MAX_SIZE"
    
    # Verificar realpath_cache
    REALPATH_CACHE_SIZE=$(php -r "echo ini_get('realpath_cache_size');")
    REALPATH_CACHE_TTL=$(php -r "echo ini_get('realpath_cache_ttl');")
    log_result "INFO" "Realpath cache" "Size: $REALPATH_CACHE_SIZE, TTL: ${REALPATH_CACHE_TTL}s"
}

# Verificar extensões de segurança
check_security_extensions() {
    echo -e "\n${BLUE}=== EXTENSÕES DE SEGURANÇA ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar extensões importantes
    SECURITY_EXTENSIONS=("filter" "hash" "mcrypt" "openssl" "sodium")
    
    for ext in "${SECURITY_EXTENSIONS[@]}"; do
        if php -m | grep -q "^$ext$"; then
            log_result "PASS" "Extensão de segurança carregada: $ext"
        else
            if [[ "$ext" == "mcrypt" ]]; then
                log_result "INFO" "mcrypt não carregado" "Obsoleto no PHP 7.2+, use sodium"
            elif [[ "$ext" == "sodium" ]]; then
                log_result "WARNING" "sodium não carregado" "Recomendado para criptografia moderna"
            else
                log_result "WARNING" "Extensão de segurança ausente: $ext"
            fi
        fi
    done
}

# Verificar logs e monitoramento
check_logging_monitoring() {
    echo -e "\n${BLUE}=== LOGS E MONITORAMENTO ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar error_log
    ERROR_LOG=$(php -r "echo ini_get('error_log');")
    if [[ -n "$ERROR_LOG" && "$ERROR_LOG" != "syslog" ]]; then
        if [[ -f "$ERROR_LOG" ]]; then
            log_result "PASS" "Error log configurado e acessível" "Arquivo: $ERROR_LOG"
        else
            log_result "WARNING" "Error log configurado mas arquivo não encontrado" "Arquivo: $ERROR_LOG"
        fi
    else
        log_result "INFO" "Error log usando syslog ou não configurado"
    fi
    
    # Verificar slow log (PHP-FPM)
    if pgrep -f php-fpm >/dev/null; then
        # Procurar por configuração de slow log nos pools
        if find /etc -name "*.conf" -path "*/php*/fpm/pool.d/*" -exec grep -l "slowlog" {} \; 2>/dev/null | head -1 >/dev/null; then
            log_result "PASS" "Slow log configurado no PHP-FPM"
        else
            log_result "INFO" "Slow log não configurado no PHP-FPM"
        fi
    fi
}

# Verificar arquivos de configuração
check_configuration_files() {
    echo -e "\n${BLUE}=== ARQUIVOS DE CONFIGURAÇÃO ===${NC}" | tee -a $REPORT_FILE
    
    # Encontrar php.ini
    PHP_INI=$(php --ini | grep "Loaded Configuration File" | cut -d: -f2 | xargs)
    if [[ -f "$PHP_INI" ]]; then
        log_result "PASS" "php.ini encontrado" "Arquivo: $PHP_INI"
        
        # Verificar permissões do php.ini
        PHP_INI_PERMS=$(stat -c "%a" "$PHP_INI" 2>/dev/null)
        if [[ "$PHP_INI_PERMS" == "644" ]] || [[ "$PHP_INI_PERMS" == "640" ]]; then
            log_result "PASS" "Permissões do php.ini adequadas" "Permissões: $PHP_INI_PERMS"
        else
            log_result "WARNING" "Permissões do php.ini podem ser inseguras" "Permissões: $PHP_INI_PERMS"
        fi
    else
        log_result "WARNING" "php.ini não encontrado"
    fi
    
    # Verificar diretório de configurações adicionais
    PHP_CONF_DIR=$(php --ini | grep "Scan for additional .ini files in" | cut -d: -f2 | xargs)
    if [[ -d "$PHP_CONF_DIR" ]]; then
        CONF_FILES=$(find "$PHP_CONF_DIR" -name "*.ini" | wc -l)
        log_result "INFO" "Arquivos de configuração adicionais" "Diretório: $PHP_CONF_DIR, Arquivos: $CONF_FILES"
    fi
}

# Verificar composer e dependências
check_composer_dependencies() {
    echo -e "\n${BLUE}=== COMPOSER E DEPENDÊNCIAS ===${NC}" | tee -a $REPORT_FILE
    
    if command -v composer >/dev/null 2>&1; then
        log_result "PASS" "Composer instalado"
        
        # Verificar se há composer.json no diretório atual ou comum
        COMPOSER_PATHS=("." "/var/www/html" "/var/www" "/usr/share/nginx/html")
        
        for path in "${COMPOSER_PATHS[@]}"; do
            if [[ -f "$path/composer.json" ]]; then
                log_result "INFO" "composer.json encontrado" "Caminho: $path"
                
                if [[ -f "$path/composer.lock" ]]; then
                    log_result "PASS" "composer.lock encontrado (dependências fixadas)"
                else
                    log_result "WARNING" "composer.lock não encontrado" "Execute 'composer install' para fixar dependências"
                fi
                
                # Verificar se vendor está no .gitignore (se .git existe)
                if [[ -d "$path/.git" ]]; then
                    if [[ -f "$path/.gitignore" ]] && grep -q "vendor" "$path/.gitignore"; then
                        log_result "PASS" "Diretório vendor no .gitignore"
                    else
                        log_result "WARNING" "Diretório vendor não está no .gitignore"
                    fi
                fi
                
                break
            fi
        done
    else
        log_result "INFO" "Composer não instalado"
    fi
}

# Gerar relatório final
generate_final_report() {
    echo -e "\n${BLUE}=== RESUMO DO ASSESSMENT ===${NC}" | tee -a $REPORT_FILE
    echo "=============================" | tee -a $REPORT_FILE
    echo "Data: $(date)" | tee -a $REPORT_FILE
    echo "Hostname: $(hostname)" | tee -a $REPORT_FILE
    echo "PHP Version: $PHP_VERSION" | tee -a $REPORT_FILE
    echo "" | tee -a $REPORT_FILE
    echo "Resultados:" | tee -a $REPORT_FILE
    echo "- Problemas Críticos: $CRITICAL_ISSUES" | tee -a $REPORT_FILE
    echo "- Avisos: $WARNING_ISSUES" | tee -a $REPORT_FILE
    echo "- Informações: $INFO_ISSUES" | tee -a $REPORT_FILE
    echo "" | tee -a $REPORT_FILE
    
    # Recomendações prioritárias
    echo "RECOMENDAÇÕES PRIORITÁRIAS:" | tee -a $REPORT_FILE
    echo "1. Mantenha o PHP sempre atualizado" | tee -a $REPORT_FILE
    echo "2. Desabilite funções perigosas em produção" | tee -a $REPORT_FILE
    echo "3. Configure display_errors=Off em produção" | tee -a $REPORT_FILE
    echo "4. Habilite e configure OPcache adequadamente" | tee -a $REPORT_FILE
    echo "5. Use HTTPS e configure session.cookie_secure=On" | tee -a $REPORT_FILE
    echo "6. Implemente validação rigorosa de entrada" | tee -a $REPORT_FILE
    echo "7. Use prepared statements para queries SQL" | tee -a $REPORT_FILE
    echo "" | tee -a $REPORT_FILE
    
    if [[ $CRITICAL_ISSUES -gt 0 ]]; then
        echo -e "${RED}⚠️  ATENÇÃO: Foram encontrados $CRITICAL_ISSUES problemas críticos que requerem ação imediata!${NC}" | tee -a $REPORT_FILE
    elif [[ $WARNING_ISSUES -gt 0 ]]; then
        echo -e "${YELLOW}⚠️  Foram encontrados $WARNING_ISSUES avisos que devem ser revisados.${NC}" | tee -a $REPORT_FILE
    else
        echo -e "${GREEN}✅ Configuração do PHP está em bom estado!${NC}" | tee -a $REPORT_FILE
    fi
    
    echo "" | tee -a $REPORT_FILE
    echo "Relatório completo salvo em: $REPORT_FILE" | tee -a $REPORT_FILE
}

# Verificar configurações de upload de arquivos
check_file_upload_security() {
    echo -e "\n${BLUE}=== SEGURANÇA DE UPLOAD DE ARQUIVOS ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar file_uploads
    FILE_UPLOADS=$(php -r "echo ini_get('file_uploads') ? 'On' : 'Off';")
    if [[ "$FILE_UPLOADS" == "On" ]]; then
        log_result "INFO" "file_uploads habilitado"
        
        # Verificar upload_tmp_dir
        UPLOAD_TMP_DIR=$(php -r "echo ini_get('upload_tmp_dir');")
        if [[ -n "$UPLOAD_TMP_DIR" ]]; then
            if [[ -d "$UPLOAD_TMP_DIR" ]]; then
                UPLOAD_PERMS=$(stat -c "%a" "$UPLOAD_TMP_DIR" 2>/dev/null)
                if [[ "$UPLOAD_PERMS" == "700" ]] || [[ "$UPLOAD_PERMS" == "750" ]]; then
                    log_result "PASS" "Permissões do diretório de upload seguras" "Dir: $UPLOAD_TMP_DIR, Perms: $UPLOAD_PERMS"
                else
                    log_result "WARNING" "Permissões do diretório de upload podem ser inseguras" "Dir: $UPLOAD_TMP_DIR, Perms: $UPLOAD_PERMS"
                fi
            else
                log_result "WARNING" "Diretório de upload temporário não existe" "Dir: $UPLOAD_TMP_DIR"
            fi
        else
            log_result "INFO" "upload_tmp_dir usando valor padrão do sistema"
        fi
        
        # Verificar max_file_uploads
        MAX_FILE_UPLOADS=$(php -r "echo ini_get('max_file_uploads');")
        if [[ $MAX_FILE_UPLOADS -le 20 ]]; then
            log_result "PASS" "max_file_uploads em valor seguro" "Valor: $MAX_FILE_UPLOADS"
        else
            log_result "WARNING" "max_file_uploads muito alto" "Valor: $MAX_FILE_UPLOADS, considere reduzir"
        fi
        
    else
        log_result "PASS" "file_uploads desabilitado"
    fi
}

# Verificar configurações de validação de entrada
check_input_validation() {
    echo -e "\n${BLUE}=== VALIDAÇÃO DE ENTRADA E DADOS ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar magic_quotes (PHP < 7.4)
    PHP_MAJOR=$(php -r "echo PHP_MAJOR_VERSION;")
    if [[ $PHP_MAJOR -lt 7 ]]; then
        MAGIC_QUOTES_GPC=$(php -r "echo ini_get('magic_quotes_gpc') ? 'On' : 'Off';")
        if [[ "$MAGIC_QUOTES_GPC" == "Off" ]]; then
            log_result "PASS" "magic_quotes_gpc desabilitado"
        else
            log_result "CRITICAL" "magic_quotes_gpc habilitado" "Use prepared statements ao invés"
        fi
    fi
    
    # Verificar register_globals (PHP < 5.4)
    if [[ $PHP_MAJOR -lt 6 ]]; then
        REGISTER_GLOBALS=$(php -r "echo ini_get('register_globals') ? 'On' : 'Off';")
        if [[ "$REGISTER_GLOBALS" == "Off" ]]; then
            log_result "PASS" "register_globals desabilitado"
        else
            log_result "CRITICAL" "register_globals habilitado" "Desabilite imediatamente"
        fi
    fi
    
    # Verificar default_charset
    DEFAULT_CHARSET=$(php -r "echo ini_get('default_charset');")
    if [[ "$DEFAULT_CHARSET" == "UTF-8" ]]; then
        log_result "PASS" "default_charset configurado para UTF-8"
    else
        log_result "WARNING" "default_charset não é UTF-8" "Valor: $DEFAULT_CHARSET"
    fi
    
    # Verificar filter.default
    FILTER_DEFAULT=$(php -r "echo ini_get('filter.default');")
    if [[ -n "$FILTER_DEFAULT" && "$FILTER_DEFAULT" != "unsafe_raw" ]]; then
        log_result "PASS" "filter.default configurado" "Valor: $FILTER_DEFAULT"
    else
        log_result "WARNING" "filter.default não configurado ou inseguro" "Configure para sanitização automática"
    fi
    
    # Verificar post_max_size vs upload_max_filesize
    POST_MAX_SIZE_BYTES=$(php -r "
        \$size = ini_get('post_max_size');
        \$unit = strtoupper(substr(\$size, -1));
        \$size = substr(\$size, 0, -1);
        switch(\$unit) {
            case 'G': echo \$size * 1024 * 1024 * 1024; break;
            case 'M': echo \$size * 1024 * 1024; break;
            case 'K': echo \$size * 1024; break;
            default: echo \$size;
        }
    ")
    
    UPLOAD_MAX_SIZE_BYTES=$(php -r "
        \$size = ini_get('upload_max_filesize');
        \$unit = strtoupper(substr(\$size, -1));
        \$size = substr(\$size, 0, -1);
        switch(\$unit) {
            case 'G': echo \$size * 1024 * 1024 * 1024; break;
            case 'M': echo \$size * 1024 * 1024; break;
            case 'K': echo \$size * 1024; break;
            default: echo \$size;
        }
    ")
    
    if [[ $POST_MAX_SIZE_BYTES -ge $UPLOAD_MAX_SIZE_BYTES ]]; then
        log_result "PASS" "post_max_size >= upload_max_filesize"
    else
        log_result "WARNING" "post_max_size < upload_max_filesize" "Pode causar problemas no upload"
    fi
}

# Verificar configurações de segurança de banco de dados
check_database_security() {
    echo -e "\n${BLUE}=== SEGURANÇA DE BANCO DE DADOS ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar extensões de banco de dados
    DB_EXTENSIONS=("pdo" "mysqli" "pgsql")
    for ext in "${DB_EXTENSIONS[@]}"; do
        if php -m | grep -q "^$ext$"; then
            log_result "PASS" "Extensão de banco segura disponível: $ext"
            
            # Verificar se mysql antigo está carregado junto com mysqli
            if [[ "$ext" == "mysqli" ]] && php -m | grep -q "^mysql$"; then
                log_result "WARNING" "Extensão mysql obsoleta carregada junto com mysqli" "Remova a extensão mysql"
            fi
        fi
    done
    
    # Verificar se mysql obsoleto está sendo usado
    if php -m | grep -q "^mysql$" && ! php -m | grep -q "^mysqli$"; then
        log_result "CRITICAL" "Extensão mysql obsoleta em uso" "Migre para mysqli ou PDO"
    fi
    
    # Verificar configurações PDO se disponível
    if php -m | grep -q "^pdo$"; then
        # Verificar se PDO está configurado para usar prepared statements por padrão
        PDO_EMULATE_PREPARES=$(php -r "
            try {
                \$pdo = new PDO('sqlite::memory:');
                echo \$pdo->getAttribute(PDO::ATTR_EMULATE_PREPARES) ? 'On' : 'Off';
            } catch (Exception \$e) {
                echo 'Unknown';
            }
        " 2>/dev/null)
        
        if [[ "$PDO_EMULATE_PREPARES" == "Off" ]]; then
            log_result "PASS" "PDO emulate prepares desabilitado (usa prepared statements reais)"
        else
            log_result "INFO" "PDO emulate prepares habilitado ou desconhecido"
        fi
    fi
}

# Verificar configurações de tratamento de erros
check_error_handling() {
    echo -e "\n${BLUE}=== TRATAMENTO DE ERROS ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar error_reporting
    ERROR_REPORTING=$(php -r "echo error_reporting();")
    if [[ "$ERROR_REPORTING" == "0" ]]; then
        log_result "WARNING" "error_reporting desabilitado completamente" "Configure para E_ALL & ~E_NOTICE em desenvolvimento"
    else
        log_result "INFO" "error_reporting configurado" "Nível: $ERROR_REPORTING"
    fi
    
    # Verificar html_errors
    HTML_ERRORS=$(php -r "echo ini_get('html_errors') ? 'On' : 'Off';")
    if [[ "$HTML_ERRORS" == "Off" ]]; then
        log_result "PASS" "html_errors desabilitado"
    else
        log_result "WARNING" "html_errors habilitado" "Pode vazar informações em produção"
    fi
    
    # Verificar ignore_repeated_errors
    IGNORE_REPEATED=$(php -r "echo ini_get('ignore_repeated_errors') ? 'On' : 'Off';")
    if [[ "$IGNORE_REPEATED" == "On" ]]; then
        log_result "PASS" "ignore_repeated_errors habilitado"
    else
        log_result "INFO" "ignore_repeated_errors desabilitado"
    fi
    
    # Verificar track_errors (deprecated em PHP 7.2)
    if [[ $PHP_MAJOR -lt 8 ]]; then
        TRACK_ERRORS=$(php -r "echo ini_get('track_errors') ? 'On' : 'Off';")
        if [[ "$TRACK_ERRORS" == "Off" ]]; then
            log_result "PASS" "track_errors desabilitado"
        else
            log_result "WARNING" "track_errors habilitado" "Obsoleto e inseguro"
        fi
    fi
    
    # Verificar xmlrpc_errors
    XMLRPC_ERRORS=$(php -r "echo ini_get('xmlrpc_errors') ? 'On' : 'Off';")
    if [[ "$XMLRPC_ERRORS" == "Off" ]]; then
        log_result "PASS" "xmlrpc_errors desabilitado"
    else
        log_result "WARNING" "xmlrpc_errors habilitado" "Pode vazar informações"
    fi
}

# Verificar limites de recursos e proteção DoS
check_resource_limits() {
    echo -e "\n${BLUE}=== LIMITES DE RECURSOS ===${NC}" | tee -a $REPORT_FILE
    
    # Verificar max_input_vars
    MAX_INPUT_VARS=$(php -r "echo ini_get('max_input_vars');")
    if [[ $MAX_INPUT_VARS -le 1000 ]]; then
        log_result "PASS" "max_input_vars em valor seguro" "Valor: $MAX_INPUT_VARS"
    else
        log_result "WARNING" "max_input_vars muito alto" "Valor: $MAX_INPUT_VARS, pode permitir ataques DoS"
    fi
    
    # Verificar max_input_nesting_level
    MAX_NESTING=$(php -r "echo ini_get('max_input_nesting_level');")
    if [[ $MAX_NESTING -le 64 ]]; then
        log_result "PASS" "max_input_nesting_level adequado" "Valor: $MAX_NESTING"
    else
        log_result "WARNING" "max_input_nesting_level muito alto" "Valor: $MAX_NESTING"
    fi
    
    # Verificar max_input_time
    MAX_INPUT_TIME=$(php -r "echo ini_get('max_input_time');")
    if [[ $MAX_INPUT_TIME -le 60 && $MAX_INPUT_TIME -gt 0 ]]; then
        log_result "PASS" "max_input_time adequado" "Valor: ${MAX_INPUT_TIME}s"
    elif [[ $MAX_INPUT_TIME -eq -1 ]]; then
        log_result "WARNING" "max_input_time ilimitado" "Configure um limite para prevenir DoS"
    else
        log_result "WARNING" "max_input_time muito alto" "Valor: ${MAX_INPUT_TIME}s"
    fi
    
    # Verificar user_ini.filename
    USER_INI_FILENAME=$(php -r "echo ini_get('user_ini.filename');")
    if [[ -z "$USER_INI_FILENAME" || "$USER_INI_FILENAME" == "" ]]; then
        log_result "PASS" "user_ini.filename desabilitado"
    else
        log_result "WARNING" "user_ini.filename habilitado" "Valor: $USER_INI_FILENAME, pode permitir bypass de configurações"
    fi
    
    # Verificar auto_prepend_file e auto_append_file
    AUTO_PREPEND=$(php -r "echo ini_get('auto_prepend_file');")
    AUTO_APPEND=$(php -r "echo ini_get('auto_append_file');")
    
    if [[ -n "$AUTO_PREPEND" ]]; then
        log_result "INFO" "auto_prepend_file configurado" "Arquivo: $AUTO_PREPEND"
    fi
    
    if [[ -n "$AUTO_APPEND" ]]; then
        log_result "INFO" "auto_append_file configurado" "Arquivo: $AUTO_APPEND"
    fi
}

# Função principal
main() {
    echo -e "${BLUE}PHP Security and Performance Assessment${NC}"
    echo -e "${BLUE}=======================================${NC}"
    echo "Iniciando assessment em $(date)"
    echo ""
    
    # Verificar se é executado como root ou com sudo
    if [[ $EUID -ne 0 ]]; then
        echo -e "${YELLOW}Aviso: Algumas verificações podem falhar sem privilégios de root.${NC}"
        echo "Recomenda-se executar com sudo para resultados completos."
        echo ""
    fi
    
    # Executar todas as verificações
    check_php_installation
    check_php_fpm
    check_security_configuration
    check_performance_configuration
    check_security_extensions
    check_logging_monitoring
    check_configuration_files
    check_composer_dependencies
	check_file_upload_security
	check_input_validation
	check_database_security
	check_error_handling
	check_resource_limits
    
    # Gerar relatório final
    generate_final_report
}

# Executar script
main "$@"
