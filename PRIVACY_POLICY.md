# Política de Privacidad — SpyFox (Escudo Anti-Phishing con IA)

**Última actualización:** 22 de diciembre de 2026

SpyFox es una extensión de navegador diseñada para proteger a usuarios de Gmail y Outlook Web contra correos de phishing, suplantación de identidad y enlaces maliciosos.

## 1. Datos que procesa la extensión
- **Datos del correo analizado (en tiempo real):** remitente visible, dirección de correo, `Reply-To`, encabezados de copia oculta (`BCC`), asunto, texto del cuerpo, enlaces y nombres de archivos adjuntos del correo que se está analizando.
- **Consultas de reputación de dominio:** únicamente el dominio del remitente (p. ej. `ejemplo.com`) se consulta en Google DNS (`dns.google`) y servicios públicos ICANN RDAP (`rdap.verisign.com`, `rdap.org`) para comprobar antigüedad, SPF y DMARC.
- **Preferencias y listas locales:** ajustes visuales (tema claro/oscuro), sensibilidad, historial reciente, lista negra (*Bloqueados*) y lista blanca (*Confiables*), almacenados exclusivamente en `chrome.storage.local` dentro de tu navegador.

## 2. Cómo se usa el backend de inteligencia artificial
Para detectar engaños semánticos y habilitar el Bot IA sin exponer claves privadas dentro del navegador, SpyFox envía el contenido necesario del correo (sin credenciales de tu cuenta de correo ni cookies) a través de un **servidor proxy seguro en Supabase** (`ikbbclvypewrsqidewse.supabase.co`), el cual reenvía la consulta por HTTPS a la API de **NVIDIA NIM** (`integrate.api.nvidia.com`) y devuelve el veredicto estructurado.

- El backend de SpyFox **no almacena** el contenido de tus correos en bases de datos.
- El usuario puede desactivar el análisis con IA en la nube en cualquier momento desde **Ajustes**, manteniendo activas las heurísticas locales.
- Opcionalmente, el usuario puede ingresar su propia clave API de NVIDIA NIM para enviar las solicitudes directamente desde su navegador.

## 3. Qué NO hacemos
- No vendemos, alquilamos ni compartimos datos personales con terceros para publicidad o perfilado.
- No recopilamos contraseñas, cookies de sesión de Gmail/Outlook ni información financiera.
- No rastreamos tu historial de navegación fuera de Gmail y Outlook Web.

## 4. Permisos utilizados
- `storage`: guardar ajustes, historial y listas blanca/negra localmente.
- `activeTab`: permitir que el popup y el escáner manual interactúen con la pestaña de correo activa.
- `host_permissions` (`ikbbclvypewrsqidewse.supabase.co`, `integrate.api.nvidia.com`, `dns.google`, `rdap.verisign.com`, `rdap.org`): ejecutar el análisis de IA en la nube y verificar la reputación real de los dominios.

## 5. Contacto
Para dudas o solicitudes sobre esta política, abre un issue en el repositorio oficial:
https://github.com/AMVMesias/Extension-SpyFox
