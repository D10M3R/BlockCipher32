#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>

// Función para convertir mensaje a mayúsculas
void to_uppercase(char *str) {
    for (int i = 0; str[i] != '\0'; i++) {
        if (str[i] >= 'a' && str[i] <= 'z') {
            str[i] = str[i] - 32;
        }
    }
}

// Derivar clave base de 5 caracteres a partir del mensaje
void derive_key_5chars(const char *M, char K[6]) {
    size_t len = strlen(M);
    for (int i = 0; i < 5; i++) {
        uint8_t sum = 0;
        for (size_t j = i; j < len; j += 5) {
            sum ^= (uint8_t)M[j];
        }
        // Mapear a 'A'..'Z'
        K[i] = 'A' + (sum % 26);
    }
    K[5] = '\0'; // terminar la cadena
}

// Función de rotación a la izquierda de 8 bits
uint8_t rotl8(uint8_t x, unsigned int n) {
    return (x << n) | (x >> (8 - n));
}

// Generar subclave para la ronda r
void generate_subkey(const char K[5], int r, char subkey[6]) {
    for (int i = 0; i < 5; i++) {
        uint8_t base = (uint8_t)K[(i + r) % 5];
        uint8_t mixed = base ^ (r & 0xFF);
        uint8_t rotated = rotl8(mixed, (i + r) & 7);
        // Mapear a 'A'..'Z'
        subkey[i] = 'A' + (rotated % 26);
    }
    subkey[5] = '\0'; // terminar la cadena
}

// Aplicar cifrado de Vigenère
void vigenere_encrypt(char *text, const char *key) {
    int text_len = strlen(text);
    int key_len = strlen(key);
    
    for (int i = 0; i < text_len; i++) {
        if (text[i] >= 'A' && text[i] <= 'Z') {
            int shift = key[i % key_len] - 'A';
            text[i] = 'A' + ((text[i] - 'A' + shift) % 26);
        }
    }
}

// Agregar padding al mensaje para que sea múltiplo de 5
void add_padding(char *text, int max_len) {
    int len = strlen(text);
    int original_len = len;
    
    // Completar hasta que sea múltiplo de 5
    while (len % 5 != 0) {
        text[len] = text[len % original_len];
        len++;
        if (len >= max_len - 1) break;
    }
    text[len] = '\0';
}

// Transposición columnar
void columnar_transposition(char *text, const char *key) {
    int text_len = strlen(text);
    int key_len = 5;
    
    // Si el texto no es múltiplo de 5, agregar padding
    char padded_text[50];
    strcpy(padded_text, text);
    add_padding(padded_text, 50);
    text_len = strlen(padded_text);
    
    int rows = text_len / key_len;
    if (rows == 0) return;
    
    // Crear matriz
    char matrix[10][6]; // máximo 10 filas, 5 columnas + '\0'
    
    // Llenar matriz por filas
    int idx = 0;
    for (int i = 0; i < rows; i++) {
        for (int j = 0; j < key_len; j++) {
            if (idx < text_len) {
                matrix[i][j] = padded_text[idx++];
            } else {
                matrix[i][j] = 'A'; // padding adicional si es necesario
            }
        }
        matrix[i][key_len] = '\0';
    }
    
    // Crear array de índices ordenados por valor ASCII de la clave
    int order[5];
    for (int i = 0; i < 5; i++) {
        order[i] = i;
    }
    
    // Ordenamiento burbuja por valor ASCII (y por índice en caso de empate)
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4 - i; j++) {
            if (key[order[j]] > key[order[j + 1]] || 
                (key[order[j]] == key[order[j + 1]] && order[j] > order[j + 1])) {
                int temp = order[j];
                order[j] = order[j + 1];
                order[j + 1] = temp;
            }
        }
    }
    
    // Leer por columnas según el orden y reconstruir texto
    idx = 0;
    for (int col_idx = 0; col_idx < key_len; col_idx++) {
        int col = order[col_idx];
        for (int row = 0; row < rows; row++) {
            if (idx < text_len) {
                text[idx++] = matrix[row][col];
            }
        }
    }
    
    // Limitar al tamaño original del texto sin padding extra
    if (idx > strlen(text)) {
        text[strlen(text)] = '\0';
    }
}

// Aplicar una ronda completa de cifrado
void cipher_round(char *block, const char *subkey, int round_num, int show_details) {
    if (show_details) {
        printf("\n--- RONDA %d ---\n", round_num);
        printf("Subclave: %s\n", subkey);
        printf("Mensaje entrada: %s\n", block);
    }
    
    // 1. Sustitución (Vigenère)
    vigenere_encrypt(block, subkey);
    if (show_details) {
        printf("Después sustitución: %s\n", block);
    }
    
    // 2. Transposición
    columnar_transposition(block, subkey);
    if (show_details) {
        printf("Después transposición: %s\n", block);
    }
}

int main() {
    char M[21]; // mensaje de máximo 20 caracteres
    char K[6];  // clave base de 5 caracteres
    char block[50]; // bloque de trabajo (con espacio para padding)
    
    // Entrada del mensaje
    printf("Ingrese el mensaje (max 20 caracteres, sin espacios ni ñ): ");
    scanf("%20s", M);
    
    // Normalizar a mayúsculas
    to_uppercase(M);
    printf("Mensaje normalizado: %s\n", M);
    
    // Derivar clave base
    derive_key_5chars(M, K);
    printf("Clave base K: %s\n", K);
    
    // Inicializar bloque con el mensaje
    strcpy(block, M);
    
    printf("\n=== INICIANDO CIFRADO POR BLOQUES (32 RONDAS) ===\n");
    
    // Aplicar 32 rondas de cifrado
    for (int r = 1; r <= 32; r++) {
        char subkey[6];
        generate_subkey(K, r, subkey);
        
        // Mostrar detalles solo en las rondas especificadas
        int show_details = (r == 1 || r == 16 || r == 27 || r == 32);
        
        cipher_round(block, subkey, r, show_details);
    }
    
    printf("\n=== RESULTADO FINAL ===\n");
    printf("Mensaje original: %s\n", M);
    printf("Clave base: %s\n", K);
    printf("Texto cifrado final: %s\n", block);
    
    return 0;
}