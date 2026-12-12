package com.example.data

internal object RegionalNameBank {

    data class NamePair(val first: List<String>, val last: List<String>, val locale: String)

    private val regionalMap = mapOf(
        // Bangladesh / India (Bengali)
        "880" to NamePair(
            listOf("Tanvir", "Rahim", "Rakib", "Arif", "Imran", "Sakib", "Fahim", "Nayeem", "Sojib", "Shohel", "Rassel", "Ripon", "Arman", "Tanmoy", "Joy", "Rony", "Al Amin", "Mehedi", "Rubel", "Shaheen"),
            listOf("Ahmed", "Islam", "Hasan", "Rahman", "Hossain", "Chowdhury", "Talukder", "Sarker", "Ali", "Khan", "Mollah", "Mia", "Uddin", "Akter", "Khandaker", "Bhuiyan", "Miah", "Patwary", "Siddique", "Talukdar"),
            "bn_IN"
        ),
        "91" to NamePair(
            listOf("Aarav", "Rahul", "Amit", "Vikram", "Rohan", "Abhishek", "Vikas", "Sanjay", "Ajay", "Manish", "Deepak", "Sunil", "Ankit", "Pankaj", "Sachin", "Alok", "Vivek", "Nitin", "Karan", "Pooja"),
            listOf("Sharma", "Verma", "Gupta", "Singh", "Kumar", "Patel", "Reddy", "Mehta", "Yadav", "Mishra", "Jha", "Thakur", "Joshi", "Bansal", "Sen", "Roy", "Das", "Chandra", "Nair", "Iyer"),
            "hi_IN"
        ),
        // Pakistan (Urdu)
        "92" to NamePair(
            listOf("Muhammad", "Ali", "Usman", "Bilal", "Hamza", "Zain", "Omer", "Fahad", "Danyal", "Farhan", "Hassan", "Hussain", "Saad", "Talha", "Waqas", "Zubair", "Yasir", "Noman", "Adnan", "Kamran"),
            listOf("Khan", "Malik", "Butt", "Awan", "Sheikh", "Qureshi", "Mughal", "Rajput", "Chaudhry", "Jutt", "Siddiqui", "Ansari", "Mirza", "Baig", "Syed", "Raza", "Nadeem", "Iqbal", "Farooq", "Akhtar"),
            "ur_PK"
        ),
        // Indonesia
        "62" to NamePair(
            listOf("Agus", "Budi", "Eko", "Joko", "Rian", "Reza", "Dimas", "Fajar", "Bayu", "Hadi", "Rahmat", "Wahyu", "Putra", "Rizki", "Surya", "Dedi", "Ahmad", "Yoga", "Galih", "Indra"),
            listOf("Pratama", "Saputra", "Wijaya", "Santoso", "Kusuma", "Hidayat", "Nugroho", "Setiawan", "Utomo", "Saputra", "Wibowo", "Hartono", "Gunawan", "Susanto", "Muliawan", "Permana", "Rahardian", "Kurniawan", "Sutedjo", "Pangestu"),
            "id_ID"
        ),
        // Vietnam
        "84" to NamePair(
            listOf("Nguyen", "Tran", "Le", "Pham", "Hoang", "Huynh", "Phuong", "Vu", "Vo", "Dang", "Bui", "Do", "Ho", "Ngo", "Duong", "Ly", "Tuan", "Minh", "Huy", "Nam"),
            listOf("Van", "Duc", "Huu", "Thanh", "Hoang", "Tuan", "Quang", "Dinh", "Xuan", "Manh", "Tien", "Trung", "Phuc", "Khang", "Hieu", "Dat", "Khoa", "Phu", "Long", "Vinh"),
            "vi_VN"
        ),
        // Thailand
        "66" to NamePair(
            listOf("Somchai", "Somsak", "Surachai", "Prasert", "Anan", "Chai", "Arthit", "Kitti", "Narong", "Petch", "Thanawat", "Saran", "Natthaphong", "Thanapon", "Chatchai", "Kamon", "Suphachai", "Thanakorn", "Piyapong", "Wanchai"),
            listOf("Srisuk", "Jaidee", "Wongsuwan", "Suksom", "Thongchai", "Charoen", "Rattanaporn", "Phuangmalai", "Boonma", "Srichai", "Inthra", "Phothisat", "Sirisak", "Khumthong", "Panyaporn", "Sukjai", "Saengthong", "Chaiyan", "Manee", "Prasong"),
            "th_TH"
        ),
        // Philippines
        "63" to NamePair(
            listOf("Juan", "Jose", "Francisco", "Antonio", "Manuel", "Pedro", "Carlos", "Luis", "Miguel", "Ramon", "Gabriel", "Angel", "Rafael", "Eduardo", "Fernando", "Ricardo", "Vicente", "Jorge", "Enrique", "Alejandro"),
            listOf("Santos", "Reyes", "Cruz", "Bautista", "Ocampo", "Aquino", "Garcia", "Mendoza", "Torres", "Fernandez", "Villanueva", "Ramos", "Castro", "Rivera", "Pascual", "Soriano", "Mercado", "Salazar", "Navarro", "Bernardo"),
            "tl_PH"
        ),
        // Russia
        "7" to NamePair(
            listOf("Alexander", "Dmitry", "Maxim", "Sergey", "Andrey", "Alexey", "Artem", "Ilya", "Kirill", "Mikhail", "Nikita", "Pavel", "Roman", "Evgeny", "Denis", "Ivan", "Vladislav", "Timur", "Egor", "Oleg"),
            listOf("Ivanov", "Smirnov", "Kuznetsov", "Popov", "Vasiliev", "Petrov", "Sokolov", "Mikhailov", "Fedorov", "Morozov", "Volkov", "Alekseev", "Lebedev", "Semenov", "Egorov", "Pavlov", "Kozlov", "Stepanov", "Nikolaev", "Orlov"),
            "ru_RU"
        ),
        // Brazil
        "55" to NamePair(
            listOf("Gabriel", "Lucas", "Matheus", "Guilherme", "Pedro", "Gustavo", "Rafael", "Felipe", "Daniel", "Bruno", "Leonardo", "Rodrigo", "Marcos", "Vinicius", "Alexandre", "Thiago", "Diego", "Eduardo", "Leandro", "Caio"),
            listOf("Silva", "Santos", "Oliveira", "Souza", "Rodrigues", "Ferreira", "Alves", "Pereira", "Lima", "Gomes", "Costa", "Ribeiro", "Martins", "Carvalho", "Almeida", "Lopes", "Soares", "Fernandes", "Vieira", "Barbosa"),
            "pt_BR"
        ),
        // Spain / Latin America
        "34" to NamePair(
            listOf("Alejandro", "Daniel", "Pablo", "Álvaro", "Adrián", "David", "Diego", "Mario", "Enrique", "Marcos", "Lucas", "Sergio", "Javier", "Carlos", "Miguel", "Jorge", "Alberto", "Raúl", "Rubén", "Víctor"),
            listOf("García", "González", "Rodríguez", "Fernández", "López", "Martínez", "Sánchez", "Pérez", "Gómez", "Martín", "Jiménez", "Ruiz", "Hernández", "Díaz", "Moreno", "Álvarez", "Muñoz", "Romero", "Alonso", "Gutiérrez"),
            "es_ES"
        )
    )

    fun getNameForRange(rangeInput: String, targetGender: String, index: Int): Triple<String, String, String> {
        val cleanRange = rangeInput.trim().replace(Regex("[^0-9]"), "")
        val matchedPair = regionalMap.entries.firstOrNull { cleanRange.startsWith(it.key) }?.value
            ?: regionalMap["880"]!! // Default to Bengali / BD region names if unknown

        val isFemale = targetGender.equals("female", ignoreCase = true)
        val fName = matchedPair.first[index.mod(matchedPair.first.size)]
        val lName = matchedPair.last[(index / matchedPair.first.size).mod(matchedPair.last.size)]
        return Triple(fName, lName, if (isFemale) "female" else "male")
    }

    fun getLocaleForRange(rangeInput: String): String {
        val cleanRange = rangeInput.trim().replace(Regex("[^0-9]"), "")
        val matched = regionalMap.entries.firstOrNull { cleanRange.startsWith(it.key) }?.value
        return matched?.locale ?: "en_US"
    }
}
