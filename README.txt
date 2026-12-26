ZAYNX - Pagina para GitHub + Render (cuenta de dueno)
=====================================================

QUE TRAE:
- server.py            = servidor (cuentas, categorias, seguridad)
- requirements.txt     = lo que Render instala
- render.yaml          = config lista para Render
- public/index.html    = tu pagina completa
- public/fondo-zaynx.jpg = tu fondo negro tech (archivo aparte)

COMO FUNCIONA LA CUENTA (asi como pediste):
- La PRIMERA persona que entra (osea tu) ve "Crear cuenta de dueno".
- Pones tu Usuario y Contrasena -> esa cuenta queda como DUENO.
- Marcas "Recordar mi cuenta siempre" y ya no te vuelve a pedir sesion
  (queda guardado 1 ano en tu celular/computadora).
- A LAS DEMAS PERSONAS NUNCA les sale "Crear cuenta".
  Solo les sale "Iniciar sesion", y solo entra quien tenga la cuenta
  del dueno (tu). Si alguien mete otro usuario/contrasena, lo rechaza.
- Los visitantes ven todo lo agregado, pero no pueden anadir nada.

OJO IMPORTANTE:
- Crea tu cuenta de dueno TU PRIMERO en cuanto se publique, porque
  el primero que cree cuenta queda como dueno.
- Guarda bien tu contrasena. Si la pierdes, hay que borrar la cuenta
  en la base de datos (avisame y te ayudo).

PASO 1: Subir a GitHub
1. Crea un repo, ej: zaynx-pagina
2. Add file > Upload files
3. Arrastra TODO el paquete (server.py, requirements.txt, render.yaml
   y la carpeta public completa con sus 2 archivos).
   Debe quedar asi:
     server.py
     requirements.txt
     render.yaml
     public/index.html
     public/fondo-zaynx.jpg
4. Commit changes

PASO 2: En Render
1. New + > Web Service, elige tu repo
2. Runtime: Python
3. Build Command: pip install -r requirements.txt
4. Start Command: python server.py
5. Plan: Free > Create Web Service

PASO 3: Variables en Render > Environment (opcionales pero recomendadas)
- SECRET_KEY: inventa una frase larga, ej: zaynx-clave-secreta-2026
  (sirve para que nadie falsifique tu sesion)
- DATABASE_URL: tu connection string de Neon gratis
  (postgresql://...) para que tu cuenta y lo agregado NO se borren
  si Render reinicia. Sin esto se usa una base interna temporal
  y al reiniciar se pierde todo, incluida tu cuenta.
  Crea la cuenta gratis en neon.tech > New Project > copia la URL.

PASO 4: Crear tu cuenta
1. Abre tu link de Render (tarda 30-60s la primera vez, se duerme solo)
2. Baja hasta abajo > "Crear cuenta de dueno"
3. Usuario: ej. saidcontrasena: min. 6 caracteres (guardala)
4. Marca "Recordar mi cuenta siempre" > Crear cuenta
5. Ya te aparece el formulario para anadir a las categorias.

Render gratis: se duerme tras ~15 min sin uso; al abrir tarda 30-60s.
