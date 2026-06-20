#define pr_fmt(fmt) "l3tp: " fmt                //pr_fmt -> macro: añade el prefijo "l3tp: " a los mensajes de log "dmesg" (pr_info, pr_err y pr_warn). El param fmt es el contenido del mensaje que se le pase a pr_info o pr_err

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// LIBRERÍAS

//Módulos de Kérnel
#include <linux/module.h>                       //lib: módulos de kernel (MODULE_...)
#include <linux/kernel.h>                       //lib: funciones y macros de kernel (pr_info, pr_err...)
#include <linux/init.h>                         //lib: macros de inicialización y limpieza (module_init y module_exit)
#include <linux/version.h>                      //lib: macros de control de versiones del kernel (LINUX_VERSION_CODE, KERNEL_VERSION)

//Librerías de red
#include <net/protocol.h>                       //lib: define struct net_protocol: se usa para registrar el handler de recepción de paquetes con inet_add_protocol
#include <linux/skbuff.h>                       //lib: define struct sk_buff, que es el contenedor que usa el kernel para los paquetes de red. Todo paquete que llega es un sk_buff
#include <linux/ip.h>                           //lib: define struct iphdr, que es la cabecera de un paquete IP. Se puede acceder a ella con ip_hdr(skb) skb->sk_buff (paquete)
#include <linux/in.h>                           //lib: define constantes para protocolos de red (IPPROTO_...)
#include <net/ip.h>                             //lib: funciones para manejar paquetes IP (inet_add_protocol, inet_del_protocol)
#include <net/route.h>                          //lib: define struct rtable y funciones para enrutar paquetes (ip_route_output_key)

//Librerías de tipos de datos
#include <linux/types.h>                        //lib: define tipos de datos (__u8, __16, __u32, __be16, __be32...). u = unsigned (0 o positivo), be = big endian ("al revés" - orden de bytes de red).
#include <linux/byteorder/generic.h>            //lib: funciones para convertir de big endian a little endian y al revés (la red es big endian pero la CPU es little endian)

//Librerías de utilidad
#include <linux/slab.h>                         //lib: funciones para asignar y liberar memoria (kmalloc, kfree)
#include <linux/errno.h>                        //lib: define códigos de error (ej. -ENOMEM para error de memoria)
#include <linux/string.h>						//lib: define memset
#include <linux/ktime.h>						//lib: define ktime_get_boottime_ns()
#include <linux/err.h>							//lib: manejo de errores - macro IS_ERR

//Librerías para workqueues
#include <linux/workqueue.h>					//lib: estructuras y funciones para trabajar con workqueues (struct work_struct, alloc_workqueue, INIT_WORK, queue_work, flush_workqueue, destroy_workqueue)

//Librerías interacción con procesador
#include <asm/msr.h>							//lib: lectura de registros MSR del procesador
#include <asm/processor.h>						//lib: define boot_cpu_data (info dle procesador detectado en boot) 
#include <asm/msr-index.h>						//lib: define constantes con algunas direcciones de MSR predefinidas
#include <linux/cpumask.h>						//lib: define read_cpu_times y la macro for_each_possible_cpu()
#include <linux/kernel_stat.h>					//lib: define kernel_cpustat

//Librerías información de memoria
#include <linux/mm.h>							//lib: define la macro PAGE_SIZE
#include <linux/vmstat.h>						//lib: define global_node_page_state
#include <linux/mmzone.h>						//lib: define las zonas de memoria

//Librerías información de red
#include <linux/netdevice.h>    				//lib: struct net_device, for_each_netdev_rcu
#include <linux/if.h>           				//lib: constantes de red
#include <linux/rcupdate.h>     				//lib: rcu_read_lock/unlock

//Librerías interfaz sysfs
#include <linux/kobject.h>						//lib: define la struct kobject (objetos en el arbol /sys/)
#include <linux/sysfs.h>						//lib: funciones y macros para trabajar con sysfs (sysfs_create_file(), __ATTR()...)

//Librerías criptografía
#include <crypto/hash.h>						//lib: define crypto_alloc_shash(), crypto_shash_setkey
#include <crypto/utils.h>						//lib: define memzero_explicit() y shash_desc_zero() para limpiar buffers con datos sensibles

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////






////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
//CONSTANTES -----------------------------------

//Protocolo L3TP -------------------------------
#define L3TP_PROTO_NUM 				253         //Número de protocolo IP para L3TP (RFC 3692, experimental). Se usará para registrar el handler de recepción de paquetes con inet_add_protocol
#define L3TP_VERSION 				3           //Versión del protocolo L3TP

//Tipos de mensaje L3TP ------------------------
#define L3TP_TYPE_REQUEST 			1           //Tipo de mensaje L3TP de petición
#define L3TP_TYPE_RESPONSE 			2           //Tipo de mensaje L3TP de respuesta

//DIRECCIONES MSR PROCESADOR -------------------
  //intel										//sin indef porque intel nunca las define en los headers del kernel
#define MSR_INTEL_RAPL_POWER_UNIT  	0x606			//Permite saber cómo interpretar las unidades (bits 3:0 - potencia W) (bits 12:8 - energía J) (bits 19:16 - tiempo s)
#define MSR_INTEL_PKG_ENERGY       	0x611			//PKG: Energía de todo el procesador
#define MSR_INTEL_PP0_ENERGY       	0x639			//PPO: Energía consumida por los nucleos (sin uncore ni mem integrada)
#define MSR_INTEL_PP1_ENERGY       	0x641			//PP1: Energía consumida por GPU integrada (si tiene)
#define MSR_INTEL_DRAM_ENERGY      	0x619			//Energía consumida por la memoria integrada
#define MSR_INTEL_PKG_POWER_INFO   	0x614			//info sobre potencia max. que puede consumir el procesador
#define MSR_IA32_TSC_ADDR          	0x010			//Time Stamp Counter: tiempo en ms desde el boot del procesador
#define MSR_INTEL_TEMP_TARGET      	0x1A2			//bits 23:16 = Tj_max (temperatura máxima de junction en °C)
#define MSR_INTEL_PKG_THERM_STATUS 	0x1B1			//bits 22:16 = "digital readout": diferencia respecto a Tj_max. Temp = Tj_max - readout
    //  MSR_IA32_APERF				0x0E8			//(ya definido) - num actual de ciclos ejecutados
	//	MSR_IA32_MPERF				0x0E7			//(ya definido) - num max de ciclos posibles a frecuencia nominal

  //AMD (Family >17h)							//ifndef: si no está definido ya (en alguna librería de headers), lo defino
#ifndef MSR_AMD_RAPL_POWER_UNIT					
#define MSR_AMD_RAPL_POWER_UNIT    	0xC0010299	
#endif												//Equivalnte a MSR_INTEL_RAPL_POWER_UNIT
#ifndef MSR_AMD_CORE_ENERGY
#define MSR_AMD_CORE_ENERGY        	0xC001029A
#endif												// = PP0
#ifndef MSR_AMD_PKG_ENERGY
#define MSR_AMD_PKG_ENERGY         	0xC001029B	
#endif												// = PKG

#define AMD_ZEN_FAMILY_MIN         	0x17		//(RAPL solo en arcs Zen y posteriores) - 0x17 = 2017 (Ryzen 1ª gen)

//BITMASK MÉTRICAS -----------------------------//usaremos TLVs para emplear un payload con métricas variables y ampliables.
#define L3TP_M_RAPL_UNITS        	0
#define L3TP_M_RAPL_PKG_ENERGY   	1
#define L3TP_M_RAPL_PP0_ENERGY   	2
#define L3TP_M_RAPL_PP1_ENERGY   	3
#define L3TP_M_RAPL_DRAM_ENERGY  	4
#define L3TP_M_RAPL_PKG_POWER_INFO 	5
#define L3TP_M_TSC               	6
#define L3TP_M_APERF_MPERF       	7
#define L3TP_M_CPU_TIMES           	8
#define L3TP_M_MEMINFO				9
#define L3TP_M_NETSTATS            	10
#define L3TP_M_TEMP_PKG            	11				//Temperatura del paquete CPU en °C (Intel: MSR_INTEL_PKG_THERM_STATUS + Tj_max)

#define L3TP_BIT(m)              	(1U << (m)) //macro: dado un número de métrica m, devuelve el bitmask con el bit m activado (desplaza un 1 (unsigned) m posiciones a la izquierda)

//PAQUETES L3TP --------------------------------
#define L3TP_TLV_FLAG_READ_ERROR   	(1U << 0)	//macros: activan las flags de "flags" en cada TLV si hay algun error
#define L3TP_TLV_FLAG_UNSUPPORTED  	(1U << 1)	// "
#define L3TP_FLAG_PARTIAL          	(1U << 0)	//está flag no es del l3tp_tlv_hdr->flags si no de l3tp_hdr->flags. Protege contra buffer overflow cuando no podemos envíar todas las métricas sent_mask != mask
#define L3TP_FLAG_AUTHENTICATED    	(1U << 1)	//flag en l3tp_hdr->flags que indica que la respuesta está autenticada con HMAC (si se ha configurado una clave)

#define L3TP_MAX_PAYLOAD 			3072		//Tamaño máximo del payload de L3TP (sin contar la cabecera). Para evitar paquetes demasiado grandes que puedan causar problemas de memoria o fragmentación.
#define L3TP_MAX_NETIFS     		16			//Máximo de interfaces de red a reportar	

//CONTROL BUFFER OVERFLOW ----------------------
#define TLV_MIN_SIZE(vstruct) (sizeof(struct l3tp_tlv_hdr) + sizeof(struct vstruct))					//calcula el tamaño de un TLV de tamaño fijo

//HMAC -----------------------------------------
#define L3TP_HMAC_LEN     			16			//Longitud del campo HMAC en la cabecera de L3TP (bytes) (16 B -> 128 bits - por eso truncamos SHA256)

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////






////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// CONFIGURACIÓN RAPL

struct l3tp_rapl_cfg {
	bool rapl_present;							//Indicará si el procesador tiene soporte RAPL
	u32  msr_units;								//dirección: factores de conversión 		(MSR_xxx_RAPL_POWER_UNIT)
	u32  msr_pkg;								//dirección: MSR energía todos los núcleos 	(MSR_xxx_PKG_ENERGY)
	u32  msr_pp0;								//dirección: MSR energía de núcleos			(MSR_INTEL_PP0_ENERGY / MSR_AMD_CORE_ENERGY)
	u32  msr_pp1;								//dirección: MSR energía GPU (0 si no hay)	(MSR_INTEL_PP1_ENERGY)	
	u32  msr_dram;								//dirección: MSR energía DRAM (0 si no hay)	(MSR_INTEL_DRAM_ENERGY)
	u32  msr_power_info;						//dirección: MSR info límites de energía	(MSR_INTEL_PKG_POWER_INFO)
	u32  tj_max;								//dirección: temperatura máxima de junction en °C (Intel: bits 23:16 de MSR_INTEL_TEMP_TARGET). 0 si no disponible
};

static struct l3tp_rapl_cfg rapl_cfg;			//Variable global para almacenar la configuración de RAPL detectada en l3tp_mod_init. Se inicializa en l3tp_detect_rapl()

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// ESTRUCTURA PAQUETE L3TP

//Cabecera
struct l3tp_hdr {	//(en bits)
	__u8   version;                             //No lo necesito, pero lo incluyo por similitud con la mayoría de procolos de red. Permite ampliación futura.
	__u8   type;                                //Tipo de mensaje L3TP (REQUEST o RESPONSE)
	__u8   flags;                               // -- lo mismo
	__u8   reserved;                            // -- lo mismo
	__be32 seq;                                 //Num de secuencia.
	__be32 metric_mask;                         //Bitmask en la que el cliente indica qué métricas quiere recibir
	__be16 payload_len;                         //Longitud del payload en bytes (sin contar cabecera)
	__be16 checksum;                            // -- Checksum del payload: no implementado de momento
	__be64 timestamp_ns;                        //Timestamp (ns) desde boot - para que el cliente pueda calcular latencia entre petición y respuesta
	__u8   hmac[L3TP_HMAC_LEN];					//Campo para HMAC-SHA256 truncado a 128 bits (16 bytes) - para autenticación de la respuesta (si se ha configurado una clave)
} __packed;                                     //Indica al compilador que no añada bytes de padding entre los campos de la estructura, para que el tamaño de la estructura sea exactamente la suma de sus campos (16 bytes)
	/* 
	┌─────────┬─────────┬─────────┬──────────┬────────────────────┬────────────────────┬─────────────────┬─────────────────┬────────────────────────┬───────────────────────┐
   	│ version │  type   │  flags  │ reserved │        seq         │    metric_mask     │   payload_len   │     checksum    │       Timestamp        │        hmac[16]       │
   	| 1 byte  │ 1 byte  │ 1 byte  │  1 byte  │      4 bytes       │      4 bytes       │    2 bytes      │    2 bytes      │	     8 bytes        │      16 x 1 byte      │ 
   	└─────────┴─────────┴─────────┴──────────┴────────────────────┴────────────────────┴─────────────────┴─────────────────┴────────────────────────┴───────────────────────┘
    0         1         2         3          4                    8                    12               14				   16						24						40
	*/

//Payload L3TP (TLVs)
struct l3tp_tlv_hdr {
	__u8   type;
	__u8   flags;
	__be16 length;
} __packed;										//no padding entre campos
	/*											
	┌─────────┬─────────┬──────────┬──────────────────────┐
	│  Type   │  Flags  │ Length   │        Value         │		TLVs (Type Length Value)
	│ 1 byte  │ 1 byte  │ 2 bytes  │     Length bytes     │
	└─────────┴─────────┴──────────┴──────────────────────┘
	*/

//Payload de los TLVs
struct l3tp_v_rapl_units  			{ __be64 power_unit_raw; 	} __packed;				//UNITS
struct l3tp_v_rapl_energy 			{ __be64 energy_raw;     	} __packed;				//PP0, PP1, DRAM
struct l3tp_v_rapl_pkg_power_info 	{ __be64 power_info_raw;  	} __packed;				//PKG
struct l3tp_v_tsc                 	{ __be64 tsc;             	} __packed;				//TSC
struct l3tp_v_aperf_mperf         	{ 
	__be64 aperf;																		//APERF
	__be64 mperf;   																	//MPERF
} __packed;
struct l3tp_v_meminfo 				{													//MEMINFO
	__be64 totalram, freeram, bufferram, cached, sharedram;
	__be64 mem_available;
	__be32 page_size, reserved;
} __packed;
struct l3tp_v_netstats_hdr 			{													//NETSTATS (header)
    __be32 num_ifaces;    						// Cuántas interfaces hay
    __be32 reserved;
} __packed;
struct l3tp_v_netstats_entry 		{
    char   name[IFNAMSIZ];     					// Nombre (eth0, wlan0, etc)			//NETSTATS
    __be32 ifindex;            					// Índice de la interfaz
    __be32 reserved;
    __be64 rx_bytes, tx_bytes;       			// Bytes recibidos/enviados
    __be64 rx_packets, tx_packets;   			// Paquetes recibidos/enviados
    __be64 rx_errors, tx_errors;     			// Errores en RX/TX
    __be64 rx_dropped, tx_dropped;   			// Paquetes descartados
} __packed;
struct l3tp_v_cpu_times_hdr   		{ __be32 num_cpus, reserved; } __packed;			//CPU TIMES (header)
struct l3tp_v_cpu_times_entry 		{													//CPU TIMES
	__be64 user_ns, nice_ns, system_ns, idle_ns;
	__be64 iowait_ns, irq_ns, softirq_ns, steal_ns;
} __packed;
struct l3tp_v_temp_pkg				{ __be32 temp_c; __be32 reserved; } __packed;		//TEMP PKG: temperatura del paquete en °C (entero sin decimales)
////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// WORK ITEM

struct l3tp_resp_work {							//WORK ITEM: se encolará en la workqueue para procesar la respuesta al cliente. Contiene los datos mínimos necesarios para construir y enviar la respuesta, copiados del paquete recibido en el handler (en contexto de softirq)
	struct work_struct work;					//Trabajo de la workqueue (definida en linux/workqueue.h)
	__be32 client_ip;							//IP del cliente (extraída de la cabecera IP del paquete recibido)
	__be32 local_ip;							//IP local (extraída de la cabecera IP del paquete recibido)
	__be32 seq;									//Número de secuencia del mensaje L3TP (extraído de la cabecera L3TP del paquete recibido)
	__be32 metric_mask;							//Bitmask de métricas solicitadas por el cliente (extraída de la cabecera L3TP del paquete recibido)
	__u8   req_hmac[L3TP_HMAC_LEN];				//Campo HMAC del mensaje recibido (extraído de la cabecera L3TP del paquete recibido)
};

static struct workqueue_struct *l3tp_wq;		//WORKQUEUE: puntero a la workqueue que se usará para procesar las respuestas a los clientes. Lo inicializo en la función de inicialización del módulo.

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// HMAC (+SYSFS)

static struct kobject *l3tp_kobj;				//sirve para representar objetos del sistema en /sys/ (compartidos entre kernel y sistema)

//static char   l3tp_key[65];  					//max 64 caracteres + NUL	(ya no almaceno la clave en texto plano)
//static size_t l3tp_keylen;					//longitud de la clave
static struct crypto_shash *l3tp_hmac_tfm;		//puntero a transformador criptográfico con la clave ya instalada (calcula el hmac sin almacenar la clave en texto plano)

static DEFINE_MUTEX(l3tp_key_mutex);			//mutex para sincronización (para cuando se accede a la clave desde diferentes hilos)

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////






////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// HMAC + SYSFS (Callback)
static int l3tp_compute_hmac(const u8 *buf, size_t len, u8 out[L3TP_HMAC_LEN])
{
	u8 digest[32];								 						 	//buffer temporal para el hash SHA256 = 32 bytes; truncamos a L3TP_HMAC_LEN (16 bytes)
	int err = -ENOKEY;														//Inicializamos err a -ENOKEY (error de clave no disponible) por si no se ha configurado una clave, así devolvemos ese error en lugar de intentar calcular el HMAC sin clave

	// --- SECCIÓN CRÍTICA (Acceso al transformador HMAC) ---
	mutex_lock(&l3tp_key_mutex);
	if (l3tp_hmac_tfm) {													//Si el transformador HMAC está configurado (si se ha configurado una clave)
		SHASH_DESC_ON_STACK(desc, l3tp_hmac_tfm);								//macro: Declara una variable desc de tipo struct shash_desc en la pila, con espacio para el descriptor del transformador l3tp_hmac_tfm
		desc->tfm = l3tp_hmac_tfm;												//Asigna el transformador al campo tfm del descriptor
		err = crypto_shash_digest(desc, buf, len, digest);						//Calcula el hash del buffer de entrada buf (la clave del usuario) de longitud len usando el descriptor desc, y almacena el resultado en digest. Devuelve 0 si éxito o error (negativo)
		shash_desc_zero(desc);													//Limpia el descriptor para eliminar datos sensibles
		if (!err) memcpy(out, digest, L3TP_HMAC_LEN);							//Si el cálculo del hash fue exitoso (err == 0), copia los primeros L3TP_HMAC_LEN (16) bytes del digest al buffer de salida out (campo hmac de la cabecera L3TP). Esto es truncar el hash a 16 bytes para ajustarlo al tamaño del campo hmac en la cabecera L3TP.
		memzero_explicit(digest, sizeof(digest));								//Limpia el buffer digest para eliminar datos sensibles
	}
	mutex_unlock(&l3tp_key_mutex);
	// --- FIN SECCIÓN CRÍTICA ------------------------------

	return err;
}

static ssize_t secret_store(struct kobject *kobj, struct kobj_attribute *attr, const char *buf, size_t count)	//se ejecuta al escribir -> echo -n "contraseña" > /sys/kernel/l3tp/secret
{	//						/sys/kernel/l3tp/	  secret_attr (secret)	   	   contenido		num bytes 
	struct crypto_shash *new_tfm, *old_tfm;								//nuevo transformador creado con la nueva clave y el antiguo (si había)
	size_t keylen = count;												//longitud de la clave

	if (keylen > 0 && buf[keylen - 1] == '\n') {						//si el ultimo caracter es un /n no lo contamos en el tamaño de la clave (keylen)
		keylen--;
	}
	if (keylen == 0 || keylen > 64) {									//si la clave está fuera del rango de tamaño devuelve error
		pr_err("clave invalida: debe tener entre 1 y 64 bytes\n");
		return -EINVAL;
	}

	new_tfm = crypto_alloc_shash("hmac(sha256)", 0, 0);					//Allocar un nuevo transformador criptográfico para calcular HMAC-SHA256. Params: nombre algoritmo, flags, tipo de transformación (0 para default). Devuelve puntero al transformador o error (IS_ERR)
	if (IS_ERR(new_tfm)) {
		pr_err("no se pudo allocar hmac(sha256): %ld\n", PTR_ERR(new_tfm));
		return PTR_ERR(new_tfm);
	}

	if (crypto_shash_setkey(new_tfm, buf, keylen)) {					//Instalar la clave en el transformador. Devuelve 0 si éxito o error (negativo)
		crypto_free_shash(new_tfm);
		return -EINVAL;
	}

	// --- SECCIÓN CRÍTICA (Acceso al transformador HMAC) ---
	mutex_lock(&l3tp_key_mutex);										
	  //memcpy(l3tp_key, buf, keylen);									// "  								copiamos keylen bytes desde buf a l3tp_key (buffer global que almacena la contraseña)
	  //l3tp_key[keylen] = '\0';										// ya no almaceno en texto plano	añadir terminador al string (string de C válido)
	  //l3tp_keylen = keylen;											// "  								ponemos la longitud de clave en la variable global definida para ello
	old_tfm = l3tp_hmac_tfm;											//guardamos el transformador antiguo para luego liberarlo (si existía)
	l3tp_hmac_tfm = new_tfm;											//actualizamos el transformador global al nuevo creado con la nueva clave
	mutex_unlock(&l3tp_key_mutex);										
	// --- FIN SECCIÓN CRÍTICA ------------------------------

	if (old_tfm) {														//si había un transformador anterior, lo libero para liberar memoria
		crypto_free_shash(old_tfm);
	}

	pr_info("clave configurada (%zu bytes)\n", keylen);
	return count;														//devuelve el tamaño de la clave (return <0 si ha habido error)
}

static struct kobj_attribute secret_attr = {						//Inicialización de la estructura (tipo kobj_attribute) que representa el archivo "secret"
    .attr = {
        .name = "secret",												//nombre archivo
        .mode = 0200													//permisos - solo escritura por propietario (-w-------)
    },
    .show = NULL,														//callback lectura (no hay - solo escritura)								
    .store = secret_store												//callback escritura
};

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// ESCRIBIR CABECERA TLV

static size_t emit_tlv_hdr(u8 *buf, u8 type, u8 flags, u16 vlen)	//Función para escribir la cabecera de un TLV en el buffer de respuesta.
{
	struct l3tp_tlv_hdr *t = (struct l3tp_tlv_hdr *)buf;				//cabecera TLV al inicio del buffer
	t->type   = type;
	t->flags  = flags;
	t->length = cpu_to_be16(vlen);
	return sizeof(*t);													//devuelve el tamaño de la cabecera TLV (4 bytes) para que el emisor sepa cuánto avanzar el offset del buffer para escribir el payload del TLV
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// LECTURA DE MÉTRICAS

// Energía (RAPL)
static size_t read_rapl_units(u8 *buf)								//Units
{
	struct l3tp_v_rapl_units *v;
	u64 raw = 0;														//VALUE
	u8 flags = 0;														//FLAGS

	if (!rapl_cfg.rapl_present) {										
		emit_tlv_hdr(buf, L3TP_M_RAPL_UNITS, L3TP_TLV_FLAG_UNSUPPORTED, 0);	//Si RAPL no está presente, emito solo la cabecera con length=0 (payload vacío) y la flag de no soportado
		return sizeof(struct l3tp_tlv_hdr);									//Devuelve solo el tamaño de la cabecera TLV (4 bytes) ya que no hay payload
	}

	if (rdmsrl_safe_on_cpu(0, rapl_cfg.msr_units, &raw))				//raw <- units: Definido en /arch/x86/include/asm/msr.h - (Ignora el nº de CPU!!! - solo actual)
		flags |= L3TP_TLV_FLAG_READ_ERROR;						    		//Si hay un error al leer el MSR, marco el TLV como error de lectura
	
	buf += emit_tlv_hdr(buf, L3TP_M_RAPL_UNITS, flags, sizeof(*v));		//Construcción de la cabecera en el buffer de respuesta
	v = (struct l3tp_v_rapl_units *)buf;								//Convertir buffer a contenedor units (big endian 64)
	v->power_unit_raw = cpu_to_be64(raw);								//Mete en be el valor leído del MSR
	return TLV_MIN_SIZE(l3tp_v_rapl_units);							//Devuelve el nuevo tamño del TLV si añadimos el payload
}

static size_t read_rapl_energy(u8 *buf, u8 type, u32 msr_addr)		//Métricas de Energía (Función Genérica) - PP0, PP1, DRAM
{
	struct l3tp_v_rapl_energy *v;
	u64 raw = 0;
	u8 flags = 0;

	if (!rapl_cfg.rapl_present || msr_addr == 0) {
		emit_tlv_hdr(buf, type, L3TP_TLV_FLAG_UNSUPPORTED, 0);				//No soportado: emito solo la cabecera con length=0 (payload vacío)
		return sizeof(struct l3tp_tlv_hdr);									//Devuelve solo el tamaño de la cabecera TLV (4 bytes)
	}

	if (rdmsrl_safe_on_cpu(0, msr_addr, &raw))
		flags |= L3TP_TLV_FLAG_READ_ERROR;

	buf += emit_tlv_hdr(buf, type, flags, sizeof(*v));
	v = (struct l3tp_v_rapl_energy *)buf;
	v->energy_raw = cpu_to_be64(raw);
	return TLV_MIN_SIZE(l3tp_v_rapl_energy);
}

static size_t read_rapl_pkg_power_info(u8 *buf)						//Energía de todo el procesador - PKG
{
	struct l3tp_v_rapl_pkg_power_info *v;
	u64 raw = 0;
	u8 flags = 0;

	if (!rapl_cfg.rapl_present || rapl_cfg.msr_power_info == 0) {
		emit_tlv_hdr(buf, L3TP_M_RAPL_PKG_POWER_INFO, L3TP_TLV_FLAG_UNSUPPORTED, 0);	//No soportado: emito solo la cabecera con length=0 (payload vacío)
		return sizeof(struct l3tp_tlv_hdr);									//Devuelve solo el tamaño de la cabecera TLV (4 bytes)
	}

	if (rdmsrl_safe_on_cpu(0, rapl_cfg.msr_power_info, &raw))
		flags |= L3TP_TLV_FLAG_READ_ERROR;
	
	buf += emit_tlv_hdr(buf, L3TP_M_RAPL_PKG_POWER_INFO, flags, sizeof(*v));
	v = (struct l3tp_v_rapl_pkg_power_info *)buf;
	v->power_info_raw = cpu_to_be64(raw);
	return TLV_MIN_SIZE(l3tp_v_rapl_pkg_power_info);
}

static size_t read_temp_pkg(u8 *buf)
{
	struct l3tp_v_temp_pkg *v;
	u64 raw = 0;
	u32 temp_c = 0;
	u8 flags = 0;

	if (boot_cpu_data.x86_vendor != X86_VENDOR_INTEL || rapl_cfg.tj_max == 0) {
		emit_tlv_hdr(buf, L3TP_M_TEMP_PKG, L3TP_TLV_FLAG_UNSUPPORTED, 0);	//Solo Intel con Tj_max detectado. AMD: trabajo futuro via hwmon/k10temp. Emito solo la cabecera con length=0 (payload vacío)
		return sizeof(struct l3tp_tlv_hdr);									//Devuelve solo el tamaño de la cabecera TLV (4 bytes)
	}

	if (rdmsrl_safe_on_cpu(0, MSR_INTEL_PKG_THERM_STATUS, &raw)) {
		flags |= L3TP_TLV_FLAG_READ_ERROR;
	} else {
		u32 readout = (u32)(raw >> 16) & 0x7F;								//bits 22:16: diferencia respecto a Tj_max
		temp_c = rapl_cfg.tj_max - readout;									//temperatura real = Tj_max - readout
	}

	buf += emit_tlv_hdr(buf, L3TP_M_TEMP_PKG, flags, sizeof(*v));
	v = (struct l3tp_v_temp_pkg *)buf;
	v->temp_c    = cpu_to_be32(temp_c);
	v->reserved  = 0;
	return TLV_MIN_SIZE(l3tp_v_temp_pkg);
}

// Tiempo y Ciclos
static size_t read_tsc(u8 *buf)										//Tiempo en ns desde boot - TSC
{
	struct l3tp_v_tsc *v;
	u64 tsc = 0;
	u8 flags = 0;

	if (rdmsrl_safe_on_cpu(0, MSR_IA32_TSC_ADDR, &tsc)) {				//no compruebo rapl_present porque TSC (y APERF / MPERF) siempre están
		flags |= L3TP_TLV_FLAG_READ_ERROR;								
	}

	buf += emit_tlv_hdr(buf, L3TP_M_TSC, flags, sizeof(*v));
	v = (struct l3tp_v_tsc *)buf;
	v->tsc = cpu_to_be64(tsc);
	return TLV_MIN_SIZE(l3tp_v_tsc);
}

static size_t read_aperf_mperf(u8 *buf)								//Ciclos totales y máximos - APERF, MPERF
{
	struct l3tp_v_aperf_mperf *v;
	u64 aperf = 0;
	u64 mperf = 0;
	u8 flags = 0;

	int err1 = rdmsrl_safe_on_cpu(0, MSR_IA32_APERF, &aperf);
	int err2 = rdmsrl_safe_on_cpu(0, MSR_IA32_MPERF, &mperf);
	if (err1 || err2) flags |= L3TP_TLV_FLAG_READ_ERROR;

	buf += emit_tlv_hdr(buf, L3TP_M_APERF_MPERF, flags, sizeof(*v));
	v = (struct l3tp_v_aperf_mperf *)buf;
	v->aperf = cpu_to_be64(aperf);
	v->mperf = cpu_to_be64(mperf);
	return TLV_MIN_SIZE(l3tp_v_aperf_mperf);
}

// Memoria
static size_t read_meminfo(u8 *buf)
{
	struct l3tp_v_meminfo *v;
	struct sysinfo si;

	si_meminfo(&si);

	buf += emit_tlv_hdr(buf, L3TP_M_MEMINFO, 0, sizeof(struct l3tp_v_meminfo));
	v = (struct l3tp_v_meminfo *)buf;
	v->totalram           = cpu_to_be64(si.totalram);
	v->freeram            = cpu_to_be64(si.freeram);
	v->bufferram          = cpu_to_be64(si.bufferram);
	v->cached             = cpu_to_be64(global_node_page_state(NR_FILE_PAGES));
	v->sharedram          = cpu_to_be64(si.sharedram);
	v->mem_available 	  = cpu_to_be64(si_mem_available());
	v->page_size          = cpu_to_be32(PAGE_SIZE);
	v->reserved           = 0;
	return TLV_MIN_SIZE(l3tp_v_meminfo);
}

//Red
static size_t read_netstats(u8 *buf, size_t tam)					//lee las estadísticas de red (rx_bytes, tx_bytes, etc.) de TODAS las interfaces de red
{																	//recibe: buf = puntero al buffer donde escribir datos de netstats, tam = espacio disponible en el buffer
	struct l3tp_v_netstats_hdr *h;										//puntero a la estructura del header de netstats (contiene el número de interfaces). Se rellenará después de procesar todas las interfaces
	struct l3tp_v_netstats_entry *e;									//puntero al princpio de los datos de cada interfaz en el buffer - se irá moviendo conforme se añadan interfaces
	struct net_device *dev;												//puntero a cada interfaz de red. Lo devuelve for_each_netdev_rcu en cada iteración
	u32 nifaces = 0;													//contador: número de interfaces procesadas
	
	size_t need_hdr  = sizeof(struct l3tp_tlv_hdr) + sizeof(*h);		//tamaño del header completo: TLV header + netstats header. Es el "encabezamiento" antes de los datos de interfaces
	size_t per_iface = sizeof(*e);										//tamaño de una entrada individual de interfaz
	size_t written;														//contador: bytes totales escritos en el buffer (empieza en need_hdr)

	if (tam < need_hdr) return 0;										//COMPROBACIÓN: si el espacio disponible es menor que el header, no podemos procesar nada. Retornamos 0

	written = need_hdr;													//sumamos el header al num de bytes escritos
	e = (struct l3tp_v_netstats_entry *)(buf + need_hdr);				//se pone el puntero e donde empiezan los datos de interfaces

	//---- SECCIÓN CRÍTICA RCU (Read Copy Update) ----
	rcu_read_lock();

	for_each_netdev_rcu(&init_net, dev) {								//macro: (definido en netdevice.h) - itera sobre TODAS las interfaces de red en init_net (el namespace por defecto). En cada iteración, dev apunta a una interfaz diferente
		struct rtnl_link_stats64 storage;									//(temporal) almacenará las estadísticas de la interfaz actual
		const struct rtnl_link_stats64 *stats;								//puntero a las estadísticas. El kernel escribe en storage y devuelve un puntero a stats
		
		if (nifaces >= L3TP_MAX_NETIFS) break;								//COMPROBACIÓN: si ya procesamos 16 interfaces (L3TP_MAX_NETIFS=16), paramos. No queremos enviar infinitas interfaces
		if (written + per_iface > tam) break;								//COMPROBACIÓN: si escribir una interfaz más excedería el tam disponible, paramos. Previene desbordamiento de buffer

		stats = dev_get_stats(dev, &storage);								//obtiene las estadísticas de la interfaz actual (dev)

		memset(e, 0, sizeof(*e));											//inicializar donde se pondrá la info de la iface en el buffer a 0
		
		strncpy(e->name, dev->name, IFNAMSIZ - 1);							//copiamos el nombre de la interfaz (ej "eth0") de dev a e. IFNAMSIZ-1 protege contra desbordamientos de buffer (constante: 16 bytes)
		
		e->ifindex    = cpu_to_be32((u32)dev->ifindex);						//índice de la interfaz asignado por el kernel
		e->rx_bytes   = cpu_to_be64(stats->rx_bytes);						//bytes RECIBIDOS por la interfaz
		e->tx_bytes   = cpu_to_be64(stats->tx_bytes);						//bytes TRANSMITIDOS por la interfaz
		e->rx_packets = cpu_to_be64(stats->rx_packets);						//PAQUETES RECIBIDOS por la interfaz
		e->tx_packets = cpu_to_be64(stats->tx_packets);						//PAQUETES TRANSMITIDOS por la interfaz
		e->rx_errors  = cpu_to_be64(stats->rx_errors);						//ERRORES en recepción (colisiones, checksum fallido)
		e->tx_errors  = cpu_to_be64(stats->tx_errors);						//ERRORES en transmisión
		e->rx_dropped = cpu_to_be64(stats->rx_dropped);						//paquetes DESCARTADOS en recepción (sin espacio en buffer)
		e->tx_dropped = cpu_to_be64(stats->tx_dropped);						//paquetes DESCARTADOS en transmisión

		e++;																//avanzamos el puntero e al siguiente slot. Como e es puntero a estructura, e++ suma automáticamente sizeof(*e) bytes
		written += per_iface;												//actualizamos el contador de bytes escritos: añadimos el tamaño de una interfaz
		nifaces++;															//incrementamos el contador de interfaces procesadas
	}
	
	rcu_read_unlock();				
	//-- FIN SECCIÓN CRÍTICA RCU (Read Copy Update) ---

	emit_tlv_hdr(buf, L3TP_M_NETSTATS, 0, (u16)(written - sizeof(struct l3tp_tlv_hdr)));	//escribe el header del TLV al principio del buffer (tipo=10, flags=0, length=bytes de payload sin contar este header)
	
	//rellenamos header interno de netstats
	h = (struct l3tp_v_netstats_hdr *)(buf + sizeof(struct l3tp_tlv_hdr));	//posicionamos h DESPUÉS del TLV header, donde comienza el header de netstats
	h->num_ifaces = cpu_to_be32(nifaces);									//número de interfaces que procesamos
	h->reserved = 0;														//campo reserved en 0 para futuras extensiones del protocolo
	/*  											
	┌───────────────────────┬────────────┬────────────┬─────        ┐
	│	 Header Netstats	│			 │			  │		...		│
	│ num_ifaces │ reserved │ Interfaz 0 │ Interfaz 1 │     ... 	│	  Payload del TLV de Netstats
	│  4 bytes   │ 4 bytes  │  96 bytes  │  96 bytes  │     ...	    │
	└───────────────────────┴────────────┴────────────┴─────     	┘
	*/
	
	return written;														//retorna el número total de bytes escritos. La función llamadora (l3tp_response_fn) usará esto para saber cuánto consumimos del buffer y ajustar el offset para el siguiente TLV
}

//tiempos de CPU
static size_t read_cpu_times(u8 *buf, size_t tam)					//funcionamiento similar a la función anterior
{
	struct l3tp_v_cpu_times_hdr   *h;
	struct l3tp_v_cpu_times_entry *e;
	int cpu;															//num de cada cpu durante la iteración
	u32 ncpus = 0;														//ontador de CPUs analizadas

	size_t need_hdr = sizeof(struct l3tp_tlv_hdr) + sizeof(*h);
	size_t per_cpu  = sizeof(*e);
	size_t written;

	if (tam < need_hdr) return 0;
	written = need_hdr;
	e = (struct l3tp_v_cpu_times_entry *)(buf + need_hdr);
	
	for_each_possible_cpu(cpu) {										//recorre las CPUs
		struct kernel_cpustat kcs = kcpustat_cpu(cpu);

		if (ncpus >= nr_cpu_ids || written + per_cpu > tam) break;

		e->user_ns    = cpu_to_be64(kcs.cpustat[CPUTIME_USER]);
		e->nice_ns    = cpu_to_be64(kcs.cpustat[CPUTIME_NICE]);
		e->system_ns  = cpu_to_be64(kcs.cpustat[CPUTIME_SYSTEM]);
		e->idle_ns    = cpu_to_be64(kcs.cpustat[CPUTIME_IDLE]);
		e->iowait_ns  = cpu_to_be64(kcs.cpustat[CPUTIME_IOWAIT]);
		e->irq_ns     = cpu_to_be64(kcs.cpustat[CPUTIME_IRQ]);
		e->softirq_ns = cpu_to_be64(kcs.cpustat[CPUTIME_SOFTIRQ]);
		e->steal_ns   = cpu_to_be64(kcs.cpustat[CPUTIME_STEAL]);

		e++;
		written += per_cpu;
		ncpus++;
	}

	emit_tlv_hdr(buf, L3TP_M_CPU_TIMES, 0, (u16)(written - sizeof(struct l3tp_tlv_hdr)));

	h = (struct l3tp_v_cpu_times_hdr *)(buf + sizeof(struct l3tp_tlv_hdr));
	h->num_cpus = cpu_to_be32(ncpus); h->reserved = 0;
	return written;
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// DETECCIÓN DE RAPL

static void __init l3tp_detect_rapl(void)							//Función para detectar si el procesador soporta RAPL y cargar las direcciones de los MSR correspondientes en la estructura rapl_cfg. Se llama desde la función de inicialización del módulo.
{
	u64 tmp;															//Variable temporal para probar la lectura de MSRs y detectar si están disponibles (en el caso de PP1 y DRAM, que no están en todos los procesadores)
	memset(&rapl_cfg, 0, sizeof(rapl_cfg));								//Inicializa la estructura de configuración de RAPL a 0 (RAPL no presente, direcciones MSR a 0)	

	switch (boot_cpu_data.x86_vendor) {									//boot_cpu_data -> struct definida en asm/processor.h: información sobre el procesador detectado en el arranque del sistema
																		//cargar direcciones en rapl_cfg
		case X86_VENDOR_INTEL:											
			rapl_cfg.rapl_present   = true;									//INTEL -> se asume RAPL
			rapl_cfg.msr_units      = MSR_INTEL_RAPL_POWER_UNIT;			
			rapl_cfg.msr_pkg        = MSR_INTEL_PKG_ENERGY;
			rapl_cfg.msr_pp0        = MSR_INTEL_PP0_ENERGY;
			rapl_cfg.msr_power_info = MSR_INTEL_PKG_POWER_INFO;
			rapl_cfg.msr_pp1  = (rdmsrl_safe_on_cpu(0, MSR_INTEL_PP1_ENERGY,  &tmp) == 0 && tmp != 0) ? MSR_INTEL_PP1_ENERGY  : 0;
			rapl_cfg.msr_dram = (rdmsrl_safe_on_cpu(0, MSR_INTEL_DRAM_ENERGY, &tmp) == 0 && tmp != 0) ? MSR_INTEL_DRAM_ENERGY : 0;
			rapl_cfg.tj_max   = (rdmsrl_safe_on_cpu(0, MSR_INTEL_TEMP_TARGET, &tmp) == 0) ? ((u32)(tmp >> 16) & 0xFF) : 0;	//bits 23:16 de MSR_INTEL_TEMP_TARGET
			
			pr_info("RAPL Intel OK (Tj_max=%u C)\n", rapl_cfg.tj_max);
			break;

		case X86_VENDOR_AMD:
			if (boot_cpu_data.x86 < AMD_ZEN_FAMILY_MIN) {					//AMD -> RAPL solo en Family 0x17 (Zen) y posteriores
				pr_info("AMD Family 0x%x: sin RAPL (minimo 0x%x)\n", boot_cpu_data.x86, AMD_ZEN_FAMILY_MIN);
				break;
			}
			rapl_cfg.rapl_present   = true;
			rapl_cfg.msr_units      = MSR_AMD_RAPL_POWER_UNIT;
			rapl_cfg.msr_pkg        = MSR_AMD_PKG_ENERGY;
			rapl_cfg.msr_pp0        = MSR_AMD_CORE_ENERGY;
			rapl_cfg.msr_power_info = 0;									//
			rapl_cfg.msr_pp1        = 0;  									//	no disponibles en AMD
			rapl_cfg.msr_dram       = 0;									// 
			rapl_cfg.tj_max			= 0;									//
			
			pr_info("AMD Family 0x%x OK\n", boot_cpu_data.x86);
			break;

		default:															
			pr_info("vendor 0x%x no reconocido, RAPL desactivado\n", boot_cpu_data.x86_vendor);
			break;
	}
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// CONSTRUCCIÓN Y ENVÍO DE PAQUETES L3TP

static int l3tp_send_packet(__be32 saddr, __be32 daddr, const void *l3tp_buf, size_t l3tp_len)
{                                                                   //Recibe: IP origen, IP destino, buffer con el contenido del mensaje L3TP (cabecera + payload) y longitud del buffer.
	struct sk_buff *skb;                                                //Puntero que apuntará al sk_buff (el paquete IP a enviar).
	struct iphdr   *iph;                                                //Puntero que apuntará a la cabecera IP del paquete (se construirá dentro del sk_buff)
	struct rtable  *rt;                                                 //Puntero que apuntará a la tabla de enrutamiento que se usará para enviar el paquete.
	struct flowi4   fl4;                                                //Estructura que se usará para buscar la ruta de envío en la tabla de enrutamiento. Contiene la IP de destino, IP de origen y num de protocolo.

	int ip_hlen = sizeof(struct iphdr);                                 //Tamaño de la cabecera IP (20 bytes, sin opciones). Se usará para calcular el tamaño total del paquete.
	int err;                                                            //Variable para almacenar la salida de la función (0 = todo bien, <0 = error)

	//Construir la estructura flowi4 para buscar la ruta de envío		[IP dest | IP origen | num de protocolo]
	memset(&fl4, 0, sizeof(fl4));										//Inicializa la estructura flowi4 a cero para evitar valores basura
	fl4.daddr        = daddr;											
	fl4.saddr        = saddr;											
	fl4.flowi4_proto = L3TP_PROTO_NUM;                                  

	//Buscar la ruta de envío en la tabla de enrutamiento
	rt = ip_route_output_key(&init_net, &fl4);							//ip_route_output_key() busca en la tabla de enrutamiento la mejor ruta para enviar un paquete con las características indicadas en fl4. Devuelve un puntero a un struct rtable con la info de la ruta (ej. interfaz de salida, gateway, etc.) o un error si no hay ruta disponible.
	if (IS_ERR(rt)) {													//si no ha encontrado una ruta
		pr_warn("ruta no disponible hacia %pI4: %ld\n", &daddr, PTR_ERR(rt));
		return PTR_ERR(rt);
	}

	//Construir el paquete IP con el mensaje L3TP como payload
	skb = alloc_skb(LL_MAX_HEADER + ip_hlen + l3tp_len, GFP_KERNEL);	//alloc_skb() asigna memoria para un nuevo sk_buff (paquete) con el tamaño indicado [tamaño máximo de cabecera de enlace (16B) + tamaño de cabecera IP (20B) + tamaño del mensaje L3TP]. 
		//																	//GFP_KERNEL: la asignación ya no se hace en un contexto atómico (GFP_ATOMIC, en softqirq), sino desde contexto de proceso (worqueue), así se puede dormir
		//																	//Devuelve un PUNTERO al nuevo sk_buff o NULL si no hay memoria disponible.
		//
		//     [ cabecera de enlace | cabecera IP | mensaje L3TP ]
		//     [  16 bytes   +   20 bytes   +    l3tp_len bytes  ]
        //     ↑
        //   .data
        //   .len=0
	
	if (!skb) {															//si devuelve NULL
		ip_rt_put(rt);														//libero la referencia a la ruta que se obtuvo con ip_route_output_key (para evitar memory leak)
		return -ENOMEM;														//código de error -ENOMEM (definido en linux/errno.h) -> indica que no hay memoria disponible
	}

	skb_reserve(skb, LL_MAX_HEADER + ip_hlen);							//skb_reserve()  -> reserva espacio al principio del buffer del sk_buff para las cabeceras de enlace e IP, dejando el puntero de datos apuntando al inicio del espacio reservado para el mensaje L3TP (Luego se añadirán las cabeceras al principio).
		//
		//     [      36 bytes vacíos      ][     16 bytes      ]
        //                		            ↑
        //                                .data
        //                                .len=0
	
	skb_put_data(skb, l3tp_buf, l3tp_len);								//skb_put_data() -> copia el contenido del buffer l3tp_buf (que contiene la cabecera y payload de L3TP) al espacio de datos del sk_buff, y actualiza el tamaño del sk_buff (+l3tp_len).
		//
		//     [      36 bytes vacíos      ][   16 bytes L3TP   ]
        //                                  ↑
        //                                .data
        //                                .len=16

	skb_push(skb, ip_hlen);												//skb_push() -> mueve el puntero de datos del sk_buff hacia atrás para reservar espacio para la cabecera IP al principio del paquete, y actualiza el tamaño del sk_buff (+ip_hlen).
		//     [ 16 vacíos ][ 20 vacíos IP ][   16 bytes L3TP   ]
        //                  ↑
        //                .data
        //                .len=36										--> El paquete final a enviar son los 36 bytes: [IP + L3TP]
	
	skb_reset_network_header(skb);										//skb_reset_network_header() -> marca la posición actual del puntero de datos como el inicio de la cabecera IP para que funciones posteriores puedan acceder a ella con ip_hdr(skb)
	iph           = ip_hdr(skb);										//puntero a la cabecera IP (rellenamos los campos)
	iph->version  = 4;														//versión del protocolo IP (IPv4) -> 4
	iph->ihl      = 5;														//longitud de la cabecera IP en palabras de 32 bits (20 bytes = 5 * 4 bytes)
	iph->tos      = 0;														//tipo de servicio (TOS) -> 0 (sin prioridad) (para QoS)
	iph->tot_len  = htons(skb->len);										//longitud total del paquete IP (cabecera + payload) en bytes  (little endian (host) -> big endian (red))
	iph->id       = 0;														//identificación del paquete -> 0 (no se fragmenta, así que no es necesario identificarlo)
	iph->frag_off = 0;														//desplazamiento de fragmento -> 0 (no se fragmenta, así que no hay desplazamiento)
	iph->ttl      = 64;														//tiempo de vida (TTL) -> 64
	iph->protocol = L3TP_PROTO_NUM;											//número de protocolo -> L3TP_PROTO_NUM (253)
	iph->saddr    = saddr;													//IP ORIGEN
	iph->daddr    = daddr;													//IP DESTINO
	iph->check    = 0;														//checksum -> 0 (lo calculo justo abajo)
	ip_send_check(iph);													//ip_send_check() -> calcula el checksum de la cabecera IP y lo rellena en el campo check. (solo )cabecera IP, no incluye el payload).
		/* 
		┌──────────────┬─────────┬──────────────────┬────────────────┬────────────────┬─────────┬──────────┬─────────────┬──────────────────┬──────────────────┐
	   	│version + ihl │   tos   │     tot_len      │       id       │    frag_off    │   ttl   │protocol  │    check    │      saddr       │      daddr       │
	   	│   4+4 bits   │ 1 byte  │     2 bytes      │    2 bytes     │    2 bytes     │ 1 byte  │ 1 byte   │   2 bytes   │    4 bytes       │    4 bytes       │
	   	└──────────────┴─────────┴──────────────────┴────────────────┴────────────────┴─────────┴──────────┴─────────────┴──────────────────┴──────────────────┘
	    0              1          2                 4                6                8        9         10             12                 16
		*/

	skb->protocol = htons(ETH_P_IP);									//skb->protocol -> tipo de protocolo del paquete a nivel de enlace (Ethernet). ETH_P_IP = paquete IP (definido en linux/if_ether.h)
	
	//Enviar el paquete IP
	skb_dst_set(skb, &rt->dst);											//skb_dst_set() -> asigna la información de la ruta de envío de rt (struct dst_entry) al sk_buff para que el kernel sepa por dónde enviar el paquete
	err = ip_local_out(&init_net, NULL, skb);							//ip_local_out() -> envía el paquete IP construido
	if (err < 0)														
		pr_warn("ip_local_out retorno %d\n", err);						//si hay algun error al enviar el paquete
	return err;
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// CONSTRUCCIÓN PAQUETE L3TP RESPUESTA

static void l3tp_response_fn(struct work_struct *ws)					//corre en contexto de proceso (workqueue) no softirq como el handler de recepción
{																		//solo paso como param el puntero al work_struct porque apunta al principio de l3tp_resp_work, que contiene el resto de campos del work item
	struct l3tp_resp_work *w = container_of(ws, struct l3tp_resp_work, work);
	/*																		
	┌─────────────────────────────────────┐									//container_of -> macro: dado un puntero (ws) y la estructura que lo contiene devuelve un puntero a la estructura completa
	│ struct l3tp_resp_work               │
	│  ┌─────────────────┐                │
	│  │ work_struct work│  ← ws apunta aquí
	│  └─────────────────┘                │
	│  __be32 client_ip  │                │
	│  __be32 local_ip   │                │
	│  __be32 seq        │                │
	│  __be32 metric_mask│                │
	└─────────────────────────────────────┘
                    ↑
              container_of retorna este puntero
	*/
	
	u8 *buf;																//buffer en el que pasaré el paquete l3tp completo
	struct l3tp_hdr *hdr;													//cabecera l3tp para el paquete de respuesta
	u32 mask = ntohl(w->metric_mask);										//bitmask del work item - be->le
	u32 sent_mask = 0;														//máscara de métricas devueltas
	size_t off = sizeof(struct l3tp_hdr);									//offset del payload l3tp
	size_t r;																//tamaño TLV añadido
	size_t cap = L3TP_MAX_PAYLOAD;											//capacida del payload l3tp antes de empezar a llenarlo
	u8 flags = 0;															//tendrá L3TP_FLAG_PARTIAL si no mandamos todas las métricas

	//Verificar HMAC del REQUEST -------------------------------------------// la verificación se hace en contexto de proceso
	{
		struct l3tp_hdr req_check = {											//rellenamos la cabecera del request para calcular el HMAC esperado. El payload no se incluye porque el cliente tampoco lo envía (payload_len=0)
			.version=L3TP_VERSION,
			.type=L3TP_TYPE_REQUEST,
			.flags=0,
			.reserved=0,
			.seq=w->seq,
			.metric_mask=w->metric_mask,
			.payload_len=0,
			.checksum=0,
			.timestamp_ns=0,
		};
		memset(req_check.hmac,0,L3TP_HMAC_LEN);									//el cliente tampoco incluye el HMAC en el cálculo, así que lo ponemos a 0 para calcular el valor esperado
		u8 expected[L3TP_HMAC_LEN];												//buffer para el HMAC esperado
		int hmac_err=l3tp_compute_hmac((u8*)&req_check,sizeof(req_check),expected);//calculamos el HMAC esperado a partir de la cabecera del request (sin payload ni HMAC)
		if(hmac_err==0){														//si el cálculo del HMAC ha ido bien (hay clave y se ha podido calcular)  -----  crypto_memneq(a, b, len) -> función de linux/crypto.h que compara dos buffers de longitud len. Devuelve 0 si son iguales
			if(crypto_memneq(expected,w->req_hmac,L3TP_HMAC_LEN)){					//si el HMAC esperado no coincide con el HMAC que envió el cliente en el request
				pr_warn("HMAC invalido desde %pI4, paquete descartado\n",&w->client_ip);
				kfree(w); 															//limpiamos el work de memoria (request descartado)
				return;																//no procesamos el request ni enviamos respuesta - se descarta
			}
		}
	}
	

	buf = kmalloc(sizeof(struct l3tp_hdr) + L3TP_MAX_PAYLOAD, GFP_KERNEL);	//reserva mem. para el paquete l3tp en la dirección de buf
	if (!buf) { kfree(w); return; }												//no suficiente mem -> limpia el work de memoria

	//Rellenar PAYLOAD l3tp ------------------------------------------------

   		// Macro: ADD_TLV ---
		//Si está activo el bit de esa métrica y la capacidad del buffer es superior a la del TLV que queremos meter
			//r = tamaño del tlv añadido por la función fn_call
			//si r no es 0
				//desplaza el offset a la derecha
				//reduce la capacidad libre del buffer
				//añade la métrica al bitmask de respuesta					//Si un TLV no caba en el buffer, la métrica no se añade (la flag PARTIAL estará activa)
		// ------------------

	#define ADD_TLV(metric, tlv_size, fn_call) do {				\
		if ((mask & L3TP_BIT(metric)) && cap >= (tlv_size)) {	\
			r = (fn_call);										\
			if (r) { 											\
				off += r; 										\
				cap -= r; 										\
				sent_mask |= L3TP_BIT(metric); 					\
			}													\
		}														\
	} while (0)																//El while(0) se pone para que la macro interprete todo el bloque que tiene dentro

	ADD_TLV(L3TP_M_RAPL_UNITS,          TLV_MIN_SIZE(l3tp_v_rapl_units),          read_rapl_units(buf + off));
	ADD_TLV(L3TP_M_RAPL_PKG_ENERGY,     TLV_MIN_SIZE(l3tp_v_rapl_energy),         read_rapl_energy(buf + off, L3TP_M_RAPL_PKG_ENERGY,  rapl_cfg.msr_pkg));
	ADD_TLV(L3TP_M_RAPL_PP0_ENERGY,     TLV_MIN_SIZE(l3tp_v_rapl_energy),         read_rapl_energy(buf + off, L3TP_M_RAPL_PP0_ENERGY,  rapl_cfg.msr_pp0));
	ADD_TLV(L3TP_M_RAPL_PP1_ENERGY,     TLV_MIN_SIZE(l3tp_v_rapl_energy),         read_rapl_energy(buf + off, L3TP_M_RAPL_PP1_ENERGY,  rapl_cfg.msr_pp1));
	ADD_TLV(L3TP_M_RAPL_DRAM_ENERGY,    TLV_MIN_SIZE(l3tp_v_rapl_energy),         read_rapl_energy(buf + off, L3TP_M_RAPL_DRAM_ENERGY, rapl_cfg.msr_dram));
	ADD_TLV(L3TP_M_RAPL_PKG_POWER_INFO, TLV_MIN_SIZE(l3tp_v_rapl_pkg_power_info), read_rapl_pkg_power_info(buf + off));
	ADD_TLV(L3TP_M_TSC,                 TLV_MIN_SIZE(l3tp_v_tsc),                 read_tsc(buf + off));
	ADD_TLV(L3TP_M_APERF_MPERF,         TLV_MIN_SIZE(l3tp_v_aperf_mperf),         read_aperf_mperf(buf + off));
	ADD_TLV(L3TP_M_CPU_TIMES, 			TLV_MIN_SIZE(l3tp_v_cpu_times_hdr), 	read_cpu_times(buf + off, cap));
	ADD_TLV(L3TP_M_MEMINFO,             TLV_MIN_SIZE(l3tp_v_meminfo),             read_meminfo(buf + off));
	ADD_TLV(L3TP_M_NETSTATS,            TLV_MIN_SIZE(l3tp_v_netstats_hdr),     read_netstats(buf + off, cap));
	ADD_TLV(L3TP_M_TEMP_PKG,            TLV_MIN_SIZE(l3tp_v_temp_pkg),            read_temp_pkg(buf + off));

	#undef ADD_TLV															//Elimina la macro

	if (sent_mask != mask) flags |= L3TP_FLAG_PARTIAL;						//Se activa la flag si no se ha podido añadir alguna métrica de las solicitadas por falta de espacio en el buffer

	//Rellenar CABECERA l3tp ----------------------------------------------
	hdr = (struct l3tp_hdr *)buf;

	hdr->version      = L3TP_VERSION;
	hdr->type         = L3TP_TYPE_RESPONSE;
	//hdr->flags        = flags;											//se añade después de firmar (o no) el paquete
	hdr->reserved     = 0;
	hdr->seq          = w->seq;
	hdr->metric_mask  = cpu_to_be32(sent_mask);								// red -> cpu  (le -> be)
	hdr->payload_len  = cpu_to_be16((u16)(off - sizeof(*hdr)));				// tamaño payload = offset del final - tamaño cabecera
	hdr->checksum     = 0;
	hdr->timestamp_ns = cpu_to_be64(ktime_get_boottime_ns());

	//Firmar la respuesta si hay clave de HMAC
	memset(hdr->hmac, 0, L3TP_HMAC_LEN);									//inicializa el campo de hmac a 0 por si no se firma (para que el cliente no reciba datos basura en ese campo)
	if (l3tp_hmac_tfm) {
    	flags |= L3TP_FLAG_AUTHENTICATED;										//solo se activa el flag si el HMAC se ha calculado con éxito
    	hdr->flags = flags;														//añade las flags a la cabecera L3TP (incluyendo la flag de autenticación si se ha calculado el HMAC correctamente)	
    	l3tp_compute_hmac(buf, off, hdr->hmac);									//calcula el HMAC; si devuelve 0 es que había clave y se ha calculado correctamente
	} else {
    	hdr->flags = flags;
	}

	l3tp_send_packet(w->local_ip, w->client_ip, buf, off);					//ENVIAR el paquete al cliente (IP destino = IP origen del paquete recibido, IP origen = IP destino del paquete recibido, payload = paquete L3TP completo)
	pr_info("Resp. enviada a %pI4 (seq=%u)\n", &w->client_ip, ntohl(w->seq));
	kfree(buf);																//libera memoria buffer construcción paquete
	kfree(w);																//libera memoria de el resp work (protección contra memory leak)
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// HANDLERS DE RECEPCIÓN Y ERRORES

static int l3tp_rcv(struct sk_buff *skb)                            //handler de recepción de paquetes. Se ejecuta cada vez que llega un paquete IP con el número de protocolo registrado (L3TP_PROTO_NUM = 253)
{                                                                   //skb* = puntero a struct sk_buff que contiene el paquete recibido
    const struct iphdr *iph;                                            //puntero a la cabecera IP del paquete
    const struct l3tp_hdr *l3h;                                         //puntero a la cabecera L3TP del paquete
  //struct l3tp_hdr resp;                                             // (movido a l3tp_response_fn) estructura para construir la cabecera de respuesta L3TP
	struct l3tp_resp_work *w; 

    //------------------------------------------------------------  ->  //Validar tamaño minimo antes de acceder a la cabecera L3TP
	if (!pskb_may_pull(skb, sizeof(struct l3tp_hdr))) {                 //pskb_may_pull(skb, N) = true si el buffer tiene al menos N bytes disponibles (el tamaño de la cabecera L3TP)
		pr_warn("Paquete demasiado corto (%u bytes)\n", skb->len);
		goto drop;                                                          //si el paquete es más cortto que la cabecera L3TP salta a la etiqueta drop
	} //----------------------------------------------------------

	iph = ip_hdr(skb);                                                  //cabecera IP del paquete
	l3h = (const struct l3tp_hdr *)skb->data;                           //cabecera l3tp del paquete

    //------------------------------------------------------------
	if (l3h->version != L3TP_VERSION) {                                 //COMPROBACIÓN de que la versión del paquete es la esperada (definida arriba)
		pr_warn("version inesperada: %u\n", l3h->version);
		goto drop;
	}
	if (l3h->type != L3TP_TYPE_REQUEST) {                               //COMPROBACIÓN de que el tipo de mensaje es REQUEST (si no es un mensaje de petición, no lo procesamos)
		goto drop;
	} //----------------------------------------------------------

	w = kmalloc(sizeof(*w), GFP_ATOMIC);
	if (!w) goto drop;

	INIT_WORK(&w->work, l3tp_response_fn);
	w->client_ip   = iph->saddr;
	w->local_ip    = iph->daddr;
	w->seq         = l3h->seq;
	w->metric_mask = l3h->metric_mask;

	memcpy(w->req_hmac, l3h->hmac, L3TP_HMAC_LEN);						//copiamos el HMAC del mensaje recibido al work item para que la función de respuesta pueda verificarlo (si hay clave de HMAC configurada) y evitar responder a mensajes falsificados

	queue_work(l3tp_wq, &w->work);

drop:
    kfree_skb(skb);                                                     //libera la memoria del sk_buff después de procesarlo (protección contra memory leak)
    return 0;                                                           //0 = paquete procesado correctamente
}


static int l3tp_err(struct sk_buff *skb, u32 info)                  //handler de errores. Se ejecuta cuando ocurre un error ICMP y el proto es L3TP_PROTO_NUM (ej. ICMP host unreachablecon num de protocolo 253)
{                                                                   //recibe como parámetros un al skb (el paquete que causó el error) y un código de información adicional (info)
    pr_warn("Error ICMP recibido para paquete L3TP\n");
    return 0;                                                           //0 = error manejado correctamente
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// ESTRUCTURA DEL PROTOCOLO

static const struct net_protocol l3tp_proto = {                     //estructura que define el protocolo de red que se va a registrar con inet_add_protocol. 
    .handler     = l3tp_rcv,                                            //handler de recepción de paquetes
    .err_handler = l3tp_err,                                            //handler de errores
    .no_policy   = 1,                                                   //indica que no se aplican políticas de seguridad (ej. SELinux) a este protocolo
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
    .netns_ok    = 1,                                                   //indica que el protocolo es compatible con network namespaces. Solo se incluye en versiones del kernel < 6.5, ya que a partir de esa versión se asume que todos los protocolos son compatibles.
#endif
};

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// CARGA Y DESCARGA DEL MÓDULO + Inicialización del protocolo

static int __init l3tp_mod_init(void)                               //función de inicialización del módulo, se ejecuta al cargar el módulo (insmod)
{                                                                   //_para_init es una macro que indica que esta función se usará solo para la inicialización del módulo, y el código asociado se puede liberar de memoria después de la inicialización
	int err;															//0 si se registra bien el proto, negativo si no
	
	//DETECCIÓN DE RAPL
	l3tp_detect_rapl();													//inicializa rapl_cfg
	
	//CREACIÓN DE /sys/kernel/l3tp/secret
	l3tp_kobj = kobject_create_and_add("l3tp", kernel_kobj);			//crea el kobject l3tp dentro de kernel_kobj (que es: /sys/kernel/) -> /sys/kernel/l3tp
	if (!l3tp_kobj) {														
		pr_err("no se pudo crear kobject sysfs\n");
		return -ENOMEM;														//si no se puede crear devuelve error
	}
	err = sysfs_create_file(l3tp_kobj, &secret_attr.attr);
	if (err != 0) {														//añade el archivo secret dentro del kobject l3tp_kobject (definido en la estructura secret_attr)
		pr_err("no se pudo crear /sys/kernel/l3tp/secret\n");
		kobject_put(l3tp_kobj);												//si no se puede crear (no da 0, da negativo), elimina el kobject y devuelve error
		return -ENOMEM;
	}

	//INICIALIZACIÓN WORKQUEUE
	l3tp_wq = alloc_workqueue("l3tp_wq", WQ_UNBOUND, 0);				//Definida arriba. WQ_UNBOUND le permite ejecutar los trabajos en cualquier nucleo de la CPU.
	if (!l3tp_wq) {														//Si no se puede crear -> ERROR (no hay memoria) 
		pr_err("no se pudo crear workqueue\n");
		sysfs_remove_file(l3tp_kobj, &secret_attr.attr);
    	kobject_put(l3tp_kobj);
		return -ENOMEM;
	}
	
	//REGISTRO DE PROTOCOLO
	err = inet_add_protocol(&l3tp_proto, L3TP_PROTO_NUM);       		//registra el protocolo (en inet_protos[] de protocol.c), asociando el número de protocolo IP (L3TP_PROTO_NUM = 253) con la estructura del protocolo definida arriba (l3tp_proto). A partir de este momento, cada vez que llegue un paquete IP con el número de protocolo 253, se ejecutará el handler l3tp_rcv
	if (err != 0) {                                                     //si inet_add_protocol devuelve un error (ej. si el número de protocolo ya está registrado por otro módulo)
		pr_err("inet_add_protocol fallo: %d\n", err);
		destroy_workqueue(l3tp_wq);											//si falla el registro del protocolo se destruye la wq
		sysfs_remove_file(l3tp_kobj, &secret_attr.attr);
		kobject_put(l3tp_kobj);
		return err;                                                         //si falla devolverá -1 (inet_add_protocol definido en /net/ipv4/protocol.c)
	}
    
    pr_info("L3TP cargado\n");                                          //mensaje de log para indicar que el módulo se ha cargado correctamente
    pr_info("configurar clave: echo -n <clave> > /sys/kernel/l3tp/secret\n");
	return 0;                                                           //0 = inicialización fue exitosa
}

static void __exit l3tp_mod_exit(void)                              //función de limpieza del módulo, se ejecuta al descargar el módulo (rmmod)
{                                                                   //__exit es una macro que indica que esta función se usará solo para la limpieza del módulo, y el código asociado se puede liberar de memoria después de la limpieza
    inet_del_protocol(&l3tp_proto, L3TP_PROTO_NUM);                     //desregistra el protocolo, eliminando la asociación entre el número de protocolo IP (L3TP_PROTO_NUM = 253) y la estructura del protocolo (l3tp_proto)
    synchronize_net();                                                  //espera a que terminen de ejecutarse todos los handlers de red en ejecución antes de continuar (para evitar condiciones de carrera)

	flush_workqueue(l3tp_wq);											//espera a que ejecutarse todos los trabajos de la Workqueue
	destroy_workqueue(l3tp_wq);

	sysfs_remove_file(l3tp_kobj, &secret_attr.attr);
	kobject_put(l3tp_kobj);												//destruye el kobject y elimina el directorio /sys/kernel/l3tp
	mutex_lock(&l3tp_key_mutex);
	if (l3tp_hmac_tfm) { 
		crypto_free_shash(l3tp_hmac_tfm); 								//destruye el transformador criptográfico si se había creado
		l3tp_hmac_tfm = NULL; 
	}
	mutex_unlock(&l3tp_key_mutex);

    pr_info("L3TP descargado\n");                                       //mensaje de log para indicar que el módulo se ha descargado correctamente
}

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////






////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// METADATOS DEL MÓDULO

module_init(l3tp_mod_init);                                         //macro que registra la función de inicialización del módulo
module_exit(l3tp_mod_exit);                                         //macro que registra la función de limpieza del módulo
                                                                        //estas macros registran las funciones en la tabla de símbolos del módulo, que se incluye como metadatos en el .ko (kernel object) al compilar el módulo, y el kernel las llama automáticamente al cargar o descargar el módulo

MODULE_LICENSE("GPL");                                              //metadato: licencia del módulo (GPL = General Public License)
MODULE_AUTHOR("Pablo Rodriguez Marin");              
MODULE_DESCRIPTION("L3TP - Layer 3 Telemetry Protocol");
MODULE_VERSION("0.1");                                              //se puede usar para controlar la compatibilidad entre módulos y el kernel